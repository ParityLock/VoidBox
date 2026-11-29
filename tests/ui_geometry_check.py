"""Offscreen UI geometry / clipping verifier for the VoidBox main window.

Not a pytest module (file name does not start with test_). Run directly:

    python tests/ui_geometry_check.py            # all scales, exit 1 on failures
    python tests/ui_geometry_check.py --scales 1.0

For each QT_SCALE_FACTOR a child process is spawned (the factor must be set
before QApplication exists). The child builds the real VoidBoxMainWindow with a
stub controller, shows it at several sizes, cycles every tab page and checks:

* buttons / checkboxes / radios / combos / labels: size >= minimumSizeHint and
  the text fits the style's contents sub-rect;
* combos: current text (and every item) fits SC_ComboBoxEditField;
* tab bars: tabRect(i) >= tabSizeHint(i), elideMode == ElideNone, no overflow;
* group boxes: title fits; required groups exist;
* interactive widgets carry a non-empty tooltip;
* sibling leaf widgets do not overlap.

Screenshots go to VOIDBOX_UI_SHOTS (default: the coordinator scratch dir).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SHOTS = Path(tempfile.gettempdir()) / "voidbox_ui_shots"
REQUIRED_GROUPS = ("Target & Launch", "Active Protection", "Quick Actions")
TOL = 1  # px tolerance


# --------------------------------------------------------------------------- child


class _StubController:
    """Minimal controller: every call returns an empty/neutral value."""

    event_bus = None

    def get_session_snapshot(self):
        return {}

    def get_rules_catalog(self):
        return []

    def get_report_dirs(self):
        return []

    def __getattr__(self, name):
        def _noop(*_a, **_k):
            if name.startswith(("start", "freeze", "resume", "force", "block", "unblock")):
                return False, "stub"
            return None

        return _noop


def _norm_title(text: str) -> str:
    return text.replace("&&", "\x00").replace("&", "").replace("\x00", "&").strip()


def _display_text(text: str) -> str:
    # mnemonic stripping for buttons / checkboxes
    return text.replace("&&", "\x00").replace("&", "").replace("\x00", "&")


def _child(scale: str, shots_dir: Path) -> dict:
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    os.environ["QT_SCALE_FACTOR"] = scale
    sys.path.insert(0, str(ROOT))

    from PyQt5.QtCore import QRect, Qt
    from PyQt5.QtGui import QFontMetrics, QTextDocument
    from PyQt5.QtWidgets import (
        QAbstractButton,
        QApplication,
        QCheckBox,
        QComboBox,
        QDoubleSpinBox,
        QGroupBox,
        QLabel,
        QLineEdit,
        QPlainTextEdit,
        QPushButton,
        QRadioButton,
        QSpinBox,
        QStackedWidget,
        QStyle,
        QStyleOptionButton,
        QStyleOptionComboBox,
        QTabBar,
        QTabWidget,
        QTextEdit,
        QToolButton,
    )

    try:
        QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
        QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    except Exception:
        pass
    app = QApplication.instance() or QApplication(["ui_geometry_check"])

    from voidbox.gui import theme as theme_mod

    for fn_name in ("apply_theme", "apply_dark_theme", "apply", "install_theme"):
        fn = getattr(theme_mod, fn_name, None)
        if callable(fn):
            try:
                fn(app)
            except TypeError:
                try:
                    fn()
                except Exception:
                    pass
            break

    from voidbox.gui.main_window import VoidBoxMainWindow

    win = VoidBoxMainWindow(_StubController())
    try:
        win._poll_timer.stop()  # keep the stub quiet; geometry is what matters
    except Exception:
        pass

    failures: dict[str, dict] = {}
    warnings: dict[str, dict] = {}

    def wname(w) -> str:
        parts = []
        cur = w
        while cur is not None and cur is not win and len(parts) < 4:
            n = cur.objectName() or type(cur).__name__
            parts.append(n)
            cur = cur.parentWidget()
        return "/".join(reversed(parts))

    def attr_name(w) -> str:
        for k, v in vars(win).items():
            if v is w:
                return f"self.{k}"
        return ""

    def report(bucket, key, w, kind, msg, ctx):
        k = f"{kind}|{key}"
        if k in bucket:
            bucket[k]["contexts"].add(ctx)
            return
        bucket[k] = {
            "kind": kind,
            "widget": type(w).__name__,
            "attr": attr_name(w),
            "path": wname(w),
            "text": key,
            "msg": msg,
            "file": type(w).__module__,
            "contexts": {ctx},
        }

    def fail(w, kind, msg, ctx, key=None):
        report(failures, key or _ident(w), w, kind, msg, ctx)

    def warn(w, kind, msg, ctx, key=None):
        report(warnings, key or _ident(w), w, kind, msg, ctx)

    def _ident(w):
        t = ""
        for getter in ("text", "title", "currentText"):
            g = getattr(w, getter, None)
            if callable(g):
                try:
                    t = g()
                except Exception:
                    t = ""
                if t:
                    break
        return f"{attr_name(w) or wname(w)} '{t[:60]}'"

    def is_internal(w) -> bool:
        cur = w
        while cur is not None and cur is not win:
            on = cur.objectName()
            if on.startswith("qt_"):
                return True
            p = cur.parentWidget()
            if isinstance(p, (QTabBar, QComboBox, QSpinBox, QDoubleSpinBox)) and cur is w:
                return True
            cur = p
        return False

    def text_width(fm: QFontMetrics, text: str) -> int:
        return max((fm.horizontalAdvance(line) for line in text.split("\n")), default=0)

    def check_size_hint(w, ctx):
        msh = w.minimumSizeHint()
        if msh.isValid():
            if w.width() + TOL < msh.width() or w.height() + TOL < msh.height():
                fail(
                    w,
                    "below_min_size_hint",
                    f"size {w.width()}x{w.height()} < minimumSizeHint {msh.width()}x{msh.height()}",
                    ctx,
                )

    def check_button(w, ctx):
        check_size_hint(w, ctx)
        text = _display_text(w.text())
        if not text:
            return
        opt = QStyleOptionButton()
        opt.initFrom(w)
        opt.text = w.text()
        opt.icon = w.icon()
        opt.iconSize = w.iconSize()
        style = w.style()
        if isinstance(w, QCheckBox):
            se = QStyle.SE_CheckBoxContents
        elif isinstance(w, QRadioButton):
            se = QStyle.SE_RadioButtonContents
        else:
            se = QStyle.SE_PushButtonContents
        rect = style.subElementRect(se, opt, w)
        if not rect.isValid() or rect.width() <= 0:
            rect = w.contentsRect()
        fm = QFontMetrics(w.font())
        need = text_width(fm, text)
        if not w.icon().isNull():
            need += w.iconSize().width() + 4
        lines = text.count("\n") + 1
        need_h = fm.height() * lines
        if need > rect.width() + TOL:
            fail(w, "text_clipped", f"text needs {need}px, contents rect {rect.width()}px (widget {w.width()}px)", ctx)
        if need_h > rect.height() + TOL and rect.height() > 0:
            fail(w, "text_clipped_v", f"text needs {need_h}px high, contents rect {rect.height()}px", ctx)

    def check_toolbutton(w, ctx):
        check_size_hint(w, ctx)
        sh = w.sizeHint()
        if w.text() and w.toolButtonStyle() != Qt.ToolButtonIconOnly:
            if w.width() + TOL < sh.width():
                fail(w, "text_clipped", f"width {w.width()} < sizeHint {sh.width()}", ctx)

    def check_label(w, ctx):
        text = w.text()
        if not text or w.pixmap() is not None and not w.pixmap().isNull():
            return
        rect = w.contentsRect()
        avail_w = rect.width() - 2 * w.margin() - max(w.indent(), 0)
        fm = QFontMetrics(w.font())
        rich = w.textFormat() == Qt.RichText or (w.textFormat() == Qt.AutoText and Qt.mightBeRichText(text))
        if w.wordWrap():
            hfw = w.heightForWidth(w.width())
            if hfw > 0 and hfw > w.height() + TOL:
                fail(w, "label_wrap_clipped", f"wrapped text needs {hfw}px high, has {w.height()}px", ctx)
            return
        if rich:
            doc = QTextDocument()
            doc.setDefaultFont(w.font())
            doc.setDocumentMargin(0)
            doc.setHtml(text)
            need = int(doc.idealWidth() + 0.999)
            need_h = int(doc.size().height())
        else:
            need = text_width(fm, text)
            need_h = fm.height() * (text.count("\n") + 1)
        if need > avail_w + TOL:
            fail(w, "label_clipped", f"text needs {need}px, has {avail_w}px", ctx)
        if need_h > rect.height() + TOL:
            fail(w, "label_clipped_v", f"text needs {need_h}px high, has {rect.height()}px", ctx)

    def combo_edit_rect(w) -> QRect:
        opt = QStyleOptionComboBox()
        opt.initFrom(w)
        opt.editable = w.isEditable()
        opt.frame = w.hasFrame()
        opt.currentText = w.currentText()
        opt.subControls = QStyle.SC_All
        return w.style().subControlRect(QStyle.CC_ComboBox, opt, QStyle.SC_ComboBoxEditField, w)

    def check_combo(w, ctx):
        check_size_hint(w, ctx)
        rect = combo_edit_rect(w)
        fm = QFontMetrics(w.font())
        icon_w = 0
        if not w.itemIcon(w.currentIndex()).isNull():
            icon_w = w.iconSize().width() + 4
        need = fm.horizontalAdvance(w.currentText()) + icon_w + 2
        if w.currentText() and need > rect.width() + TOL:
            fail(
                w,
                "combo_text_clipped",
                f"current text needs {need}px, edit field {rect.width()}px (combo {w.width()}px)",
                ctx,
            )
        if rect.right() >= w.width() or rect.left() < 0:
            fail(w, "combo_editfield_outside", f"edit field {rect} outside widget width {w.width()}", ctx)
        longest = max((fm.horizontalAdvance(w.itemText(i)) for i in range(w.count())), default=0) + 2
        if longest > rect.width() + TOL:
            fail(
                w,
                "combo_item_clipped",
                f"longest item needs {longest}px, edit field {rect.width()}px",
                ctx,
            )

    def check_tabbar(bar, ctx):
        key = f"{attr_name(bar.parentWidget()) or wname(bar)} tabs"
        if bar.elideMode() != Qt.ElideNone:
            fail(bar, "tab_elide_mode", f"elideMode={int(bar.elideMode())} (want ElideNone)", ctx, key)
        total = 0
        for i in range(bar.count()):
            r = bar.tabRect(i)
            hint = bar.tabSizeHint(i)
            total += r.width()
            if r.width() + TOL < hint.width():
                fail(
                    bar,
                    "tab_clipped",
                    f"tab '{bar.tabText(i)}' rect {r.width()} < hint {hint.width()}",
                    ctx,
                    f"{key} '{bar.tabText(i)}'",
                )
            fm = QFontMetrics(bar.font())
            if fm.horizontalAdvance(bar.tabText(i)) > r.width():
                fail(bar, "tab_text_clipped", f"tab '{bar.tabText(i)}' text wider than tab", ctx, f"{key} '{bar.tabText(i)}'")
        if bar.count() and total > bar.width() + TOL:
            fail(bar, "tabs_overflow", f"tabs need {total}px, bar {bar.width()}px (scroll arrows/hidden tabs)", ctx, key)

    def check_groupbox(g, ctx):
        title = _norm_title(g.title())
        if not title:
            return
        fm = QFontMetrics(g.font())
        need = fm.horizontalAdvance(title) + 24
        if need > g.width() + TOL:
            fail(g, "group_title_clipped", f"title needs ~{need}px, box {g.width()}px", ctx)

    def check_overlap(widgets, ctx):
        by_parent: dict[int, list] = {}
        for w in widgets:
            p = w.parentWidget()
            if p is None:
                continue
            by_parent.setdefault(id(p), []).append(w)
        for sibs in by_parent.values():
            for i in range(len(sibs)):
                for j in range(i + 1, len(sibs)):
                    a, b = sibs[i], sibs[j]
                    inter = a.geometry().intersected(b.geometry())
                    if inter.width() > TOL and inter.height() > TOL:
                        fail(
                            a,
                            "overlap",
                            f"overlaps {type(b).__name__} {_ident(b)} by {inter.width()}x{inter.height()}",
                            ctx,
                            f"{_ident(a)} x {_ident(b)}",
                        )

    LEAF_TYPES = (
        QAbstractButton,
        QLabel,
        QComboBox,
        QLineEdit,
        QSpinBox,
        QDoubleSpinBox,
        QPlainTextEdit,
        QTextEdit,
    )

    def run_checks(ctx):
        app.processEvents()
        visible = [w for w in win.findChildren(type(win).__mro__[-2]) if False]  # placeholder
        leaves = []
        for cls in LEAF_TYPES:
            for w in win.findChildren(cls):
                if w.isVisible() and not is_internal(w) and w.width() > 0:
                    leaves.append(w)
        seen = set()
        uniq = []
        for w in leaves:
            if id(w) not in seen:
                seen.add(id(w))
                uniq.append(w)
        for w in uniq:
            if isinstance(w, QToolButton):
                check_toolbutton(w, ctx)
            elif isinstance(w, (QPushButton, QCheckBox, QRadioButton)):
                check_button(w, ctx)
            elif isinstance(w, QComboBox):
                check_combo(w, ctx)
            elif isinstance(w, QLabel):
                check_label(w, ctx)
        for bar in win.findChildren(QTabBar):
            if bar.isVisible():
                check_tabbar(bar, ctx)
        for g in win.findChildren(QGroupBox):
            if g.isVisible():
                check_groupbox(g, ctx)
                uniq.append(g)
        check_overlap(uniq, ctx)
        del visible

    def make_current(tw: QTabWidget, idx: int):
        # ensure every ancestor tab page is current, then select idx
        chain = []
        cur = tw.parentWidget()
        child = tw
        while cur is not None and cur is not win:
            if isinstance(cur, QStackedWidget) and isinstance(cur.parentWidget(), QTabWidget):
                chain.append((cur.parentWidget(), child))
            child = cur
            cur = cur.parentWidget()
        for outer, page in reversed(chain):
            i = outer.indexOf(page)
            if i >= 0:
                outer.setCurrentIndex(i)
        tw.setCurrentIndex(idx)
        app.processEvents()

    win.show()
    app.processEvents()
    min_sz = win.minimumSize().expandedTo(win.minimumSizeHint())
    sizes = [
        ("min", min_sz.width(), min_sz.height()),
        ("1280x800", 1280, 800),
        ("1920x1080", 1920, 1080),
    ]
    shots = []
    shots_dir.mkdir(parents=True, exist_ok=True)
    tab_widgets = [tw for tw in win.findChildren(QTabWidget)]
    # top-level tab widgets: not nested inside another tab widget
    def depth(tw):
        d = 0
        p = tw.parentWidget()
        while p is not None:
            if isinstance(p, QTabWidget):
                d += 1
            p = p.parentWidget()
        return d

    tab_widgets.sort(key=depth)
    stag = scale.replace(".", "")
    for label, wdt, hgt in sizes:
        win.resize(wdt, hgt)
        app.processEvents()
        app.processEvents()
        actual = f"{win.width()}x{win.height()}"
        ctx = f"scale={scale} size={label}({actual})"
        run_checks(ctx + " default")
        p = shots_dir / f"ui_s{stag}_{label}_default.png"
        win.grab().save(str(p))
        shots.append(str(p))
        originals = [(tw, tw.currentIndex()) for tw in tab_widgets]
        for tw in tab_widgets:
            for i in range(tw.count()):
                make_current(tw, i)
                run_checks(f"{ctx} tab='{tw.tabText(i)}'")
                if label == "1280x800" and depth(tw) == 0 and tw.count() > 2:
                    safe = "".join(c if c.isalnum() else "_" for c in tw.tabText(i))[:24]
                    p = shots_dir / f"ui_s{stag}_{label}_tab{i}_{safe}.png"
                    win.grab().save(str(p))
                    shots.append(str(p))
        for tw, i in originals:
            tw.setCurrentIndex(i)
        app.processEvents()

    # group boxes / tooltips (structure checks, size independent)
    titles = [_norm_title(g.title()) for g in win.findChildren(QGroupBox)]
    for req in REQUIRED_GROUPS:
        if not any(t.lower() == req.lower() for t in titles):
            failures[f"missing_group|{req}"] = {
                "kind": "missing_group",
                "widget": "QGroupBox",
                "attr": "",
                "path": "",
                "text": req,
                "msg": f"no QGroupBox titled '{req}' (found: {titles})",
                "file": "voidbox.gui.main_window",
                "contexts": {"structure"},
            }
    for cls in (QPushButton, QToolButton, QCheckBox, QRadioButton, QComboBox):
        for w in win.findChildren(cls):
            if is_internal(w):
                continue
            if not (w.toolTip() or "").strip():
                fail(w, "missing_tooltip", "no tooltip", "structure")
    for cls in (QLineEdit, QSpinBox, QDoubleSpinBox):
        for w in win.findChildren(cls):
            if is_internal(w) or isinstance(w.parentWidget(), (QComboBox, QSpinBox, QDoubleSpinBox)):
                continue
            if not (w.toolTip() or "").strip():
                warn(w, "missing_tooltip", "no tooltip (input field)", "structure")

    win.close()

    def ser(b):
        out = []
        for v in b.values():
            v = dict(v)
            v["contexts"] = sorted(v["contexts"])
            out.append(v)
        return sorted(out, key=lambda x: (x["kind"], x["text"]))

    return {"scale": scale, "failures": ser(failures), "warnings": ser(warnings), "shots": shots}


# --------------------------------------------------------------------------- parent


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scales", default="1.0,1.5")
    ap.add_argument("--child", default="")
    ap.add_argument("--shots", default=os.environ.get("VOIDBOX_UI_SHOTS", str(DEFAULT_SHOTS)))
    ap.add_argument("--json", default="")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    if args.child:
        res = _child(args.child, Path(args.shots))
        print("@@JSON@@" + json.dumps(res))
        return 0

    results = []
    for scale in [s.strip() for s in args.scales.split(",") if s.strip()]:
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen", QT_SCALE_FACTOR=scale)
        if not env.get("QT_QPA_FONTDIR") and Path(r"C:\Windows\Fonts").is_dir():
            env["QT_QPA_FONTDIR"] = r"C:\Windows\Fonts"
        env.pop("QT_AUTO_SCREEN_SCALE_FACTOR", None)
        proc = subprocess.run(
            [sys.executable, __file__, "--child", scale, "--shots", args.shots],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(ROOT),
            timeout=600,
        )
        payload = None
        for line in proc.stdout.splitlines():
            if line.startswith("@@JSON@@"):
                payload = json.loads(line[8:])
        if payload is None:
            print(f"[scale {scale}] child crashed (rc={proc.returncode})")
            print(proc.stdout[-4000:])
            print(proc.stderr[-4000:])
            return 2
        results.append(payload)

    # merge across scales by (kind, text)
    merged: dict[str, dict] = {}
    for res in results:
        for f in res["failures"]:
            k = f"{f['kind']}|{f['text']}|{f['msg'] if args.verbose else ''}"
            m = merged.setdefault(k, dict(f, contexts=[]))
            m["contexts"] = sorted(set(m["contexts"]) | set(f["contexts"]))
    total = len(merged)
    by_file: dict[str, list] = {}
    for f in merged.values():
        by_file.setdefault(f["file"], []).append(f)
    for file, items in sorted(by_file.items()):
        print(f"== {file} ({len(items)})")
        for f in sorted(items, key=lambda x: (x["kind"], x["text"])):
            ctxs = f["contexts"]
            ctx_s = ctxs[0] + (f" (+{len(ctxs) - 1} more)" if len(ctxs) > 1 else "")
            print(f"  FAIL {f['kind']}: {f['text']} [{f['widget']}] - {f['msg']} @ {ctx_s}")
    nwarn = sum(len(r["warnings"]) for r in results)
    if args.verbose:
        for r in results:
            for wv in r["warnings"]:
                print(f"  WARN {wv['kind']}: {wv['text']} - {wv['msg']}")
    print(f"Screenshots: {len(sum((r['shots'] for r in results), []))} in {args.shots}")
    print(f"RESULT: {total} failure(s), {nwarn} warning(s)")
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2), encoding="utf-8")
    return 1 if total else 0


if __name__ == "__main__":
    raise SystemExit(main())
