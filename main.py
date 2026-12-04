"""VoidBox entry point supporting Dark PyQt5 GUI, headless CLI analysis, and .wsb generation."""

from __future__ import annotations

import argparse
import multiprocessing
import os
import sys
import time
import traceback

from voidbox import __version__
from voidbox.core.models import TargetConfig, TargetMode
from voidbox.core.paths import get_app_dir, get_sandbox_share_dir, get_writable_data_dir


def _write_crash_log(exc_text: str) -> None:
    targets = [get_writable_data_dir() / "crash.log"]
    share_dir = get_sandbox_share_dir()
    if share_dir is not None:
        targets.append(share_dir / "Reports" / "crash.log")
    for path in targets:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                fh.write("\n--- VoidBox Crash ---\n")
                fh.write(exc_text)
                fh.write("\n")
        except Exception:
            continue


def _run_generate_wsb(args: argparse.Namespace) -> int:
    from voidbox.core.paths import find_built_exe_dir
    from voidbox.core.wsb_generator import WsbConfig, _default_python_dir, default_wsb_config, write_wsb_file

    cfg: WsbConfig = default_wsb_config()
    if args.share_dir:
        cfg.host_share_dir = args.share_dir
    if args.standalone_exe_mode:
        cfg.standalone_exe_mode = True
        cfg.voidbox_dir = str(find_built_exe_dir() or get_app_dir())
        cfg.python_dir = ""
    if args.dev_python_mode:
        cfg.standalone_exe_mode = False
        cfg.voidbox_dir = str(get_app_dir())
        if not cfg.python_dir:
            cfg.python_dir = _default_python_dir()

    out_path = args.wsb_output or str(get_app_dir() / "Sandbox_Runner.wsb")
    written = write_wsb_file(out_path, cfg, create_share_dir=not args.no_create_share)
    print(f"[OK] Generated Windows Sandbox config: {written}")
    print(f"     Host share folder : {cfg.host_share_dir} (ReadOnly=false)")
    print(f"     VoidBox source/exe: {cfg.voidbox_dir} (ReadOnly=true, standalone={cfg.standalone_exe_mode})")
    if not cfg.standalone_exe_mode:
        print(f"     Host Python folder: {cfg.python_dir} -> C:\\VoidBoxPython (ReadOnly=true)")
    return 0


def _run_headless(args: argparse.Namespace) -> int:
    from voidbox.core.controller import AnalysisController

    if not args.target and not args.winr:
        print("[ERROR] Headless mode requires --target <path> or --winr <command>.", file=sys.stderr)
        return 2

    if args.winr:
        cfg = TargetConfig(
            mode=TargetMode.WIN_R,
            winr_command=args.winr,
            working_dir=args.workdir or "",
            timeout_seconds=int(args.timeout),
            block_outbound_on_start=bool(args.block_net),
            strict_sandbox_net_lockdown=bool(args.strict_lockdown),
            self_protect_enabled=not bool(args.no_self_protect),
            custom_export_dir=args.export_dir or "",
        )
    else:
        cfg = TargetConfig(
            mode=TargetMode.FILE,
            file_path=args.target,
            arguments=args.args or "",
            working_dir=args.workdir or "",
            timeout_seconds=int(args.timeout),
            block_outbound_on_start=bool(args.block_net),
            strict_sandbox_net_lockdown=bool(args.strict_lockdown),
            self_protect_enabled=not bool(args.no_self_protect),
            custom_export_dir=args.export_dir or "",
        )

    controller = AnalysisController()
    ok, msg = controller.start_session(cfg)
    print(msg)
    if not ok:
        return 1

    try:
        while True:
            snap = controller.get_session_snapshot()
            if not snap["running"]:
                break
            time.sleep(0.15)
    except KeyboardInterrupt:
        print("\n[INFO] Interrupted by user; stopping session...")

    summary = controller.stop_session(terminate_target=True, reason="Headless run complete")
    print(
        f"[DONE] Verdict: [{summary.final_verdict.value}] (Score: {summary.final_score}) | "
        f"Duration: {summary.duration_ms:.1f} ms"
    )
    print(f"       Reason : {summary.verdict_reason}")
    for path in summary.export_paths:
        print(f"       Export : {path}")
    return 0


def _run_gui() -> int:
    from PyQt5.QtCore import Qt
    from PyQt5.QtWidgets import QApplication

    from voidbox.core.controller import AnalysisController
    from voidbox.core.paths import seed_sandbox_profile_decoys
    from voidbox.gui.main_window import VoidBoxMainWindow

    seed_sandbox_profile_decoys()

    # Prevent uncaught PyQt5 slot/timer exceptions from calling qFatal/abort() and skipping atexit firewall cleanup.
    prev_excepthook = sys.excepthook

    def _qt_safe_excepthook(exc_type, exc_value, exc_tb) -> None:
        tb_text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        _write_crash_log(tb_text)
        try:
            prev_excepthook(exc_type, exc_value, exc_tb)
        except Exception:
            pass

    sys.excepthook = _qt_safe_excepthook

    # High-DPI setup must happen before the QApplication is constructed.
    if hasattr(QApplication, "setHighDpiScaleFactorRoundingPolicy") and hasattr(
        Qt, "HighDpiScaleFactorRoundingPolicy"
    ):
        QApplication.setHighDpiScaleFactorRoundingPolicy(
            Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
        )
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)

    app = QApplication(sys.argv)
    app.setApplicationName("VoidBox")
    app.setApplicationVersion(__version__)

    from voidbox.gui.theme import apply_theme

    apply_theme(app)

    controller = AnalysisController()
    window = VoidBoxMainWindow(controller)
    if os.environ.get("QT_QPA_PLATFORM", "").lower() == "offscreen":
        window.show()
    else:
        window.showMaximized()
    return app.exec_()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="VoidBox",
        description="VoidBox - Modular Sandboxed Behavioral Analyzer",
    )
    parser.add_argument("--version", action="version", version=f"VoidBox {__version__}")

    parser.add_argument("--generate-wsb", action="store_true", help="Generate Sandbox_Runner.wsb XML file")
    parser.add_argument("--wsb-output", default="", help="Output path for generated .wsb file")
    parser.add_argument("--share-dir", default="", help=r"Host share directory (default: C:\SandboxShare)")
    parser.add_argument("--no-create-share", action="store_true", help="Do not create host share directory")
    parser.add_argument(
        "--dev-python-mode",
        action="store_true",
        help="Generate .wsb mapping host Python + source scripts instead of standalone VoidBox.exe",
    )
    parser.add_argument(
        "--standalone-exe-mode",
        action="store_true",
        help="Generate .wsb mapping dist/VoidBox.exe only (without host Python)",
    )

    parser.add_argument("--headless", action="store_true", help="Run behavioral analysis without GUI")
    parser.add_argument("--target", default="", help="Target executable or script path for --headless")
    parser.add_argument("--args", default="", help="Target arguments for --headless")
    parser.add_argument("--workdir", default="", help="Working directory override for --headless")
    parser.add_argument("--winr", default="", help="Raw Win+R command string for --headless")
    parser.add_argument("--timeout", type=int, default=60, help="Timeout in seconds (0 = unlimited)")
    parser.add_argument("--block-net", action="store_true", help="Block target outbound traffic at launch")
    parser.add_argument("--strict-lockdown", action="store_true", help="Enable strict sandbox outbound lockdown")
    parser.add_argument("--no-self-protect", action="store_true", help="Disable active Kill-Switch watchdog")
    parser.add_argument("--export-dir", default="", help="Additional report export root directory")
    parser.add_argument(
        "--vt-check",
        nargs="+",
        default=None,
        help="Open compact VirusTotal / Threat-Intel hash lookup mini-window(s) for up to 15 files",
    )
    parser.add_argument(
        "--send-to-samples",
        nargs="+",
        default=None,
        help=r"Copy selected file(s) directly into C:\SandboxShare\Samples",
    )
    parser.add_argument(
        "--open-vt-upload",
        action="store_true",
        help="Open the clean VirusTotal web upload page in a mini browser window",
    )
    parser.add_argument(
        "--setup-context-menu",
        action="store_true",
        help="Open the interactive Windows Explorer context menu setup dialog",
    )
    return parser


def main() -> int:
    multiprocessing.freeze_support()
    parser = _build_parser()
    args = parser.parse_args()

    try:
        if args.setup_context_menu:
            from voidbox.gui.context_menu_setup import run_context_menu_setup_gui

            return run_context_menu_setup_gui()
        if args.open_vt_upload:
            from voidbox.gui.vt_widget import open_url_in_mini_browser

            open_url_in_mini_browser("https://www.virustotal.com/gui/home/upload")
            return 0
        if args.send_to_samples:
            from voidbox.gui.vt_widget import run_send_to_samples_cli

            return run_send_to_samples_cli(list(args.send_to_samples))
        if args.vt_check:
            from voidbox.gui.vt_widget import run_vt_check_gui

            return run_vt_check_gui(list(args.vt_check))
        if args.generate_wsb:
            return _run_generate_wsb(args)
        if args.headless:
            return _run_headless(args)
        return _run_gui()
    except Exception:
        tb = traceback.format_exc()
        _write_crash_log(tb)
        print(tb, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
