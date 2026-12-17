"""Windows Sandbox (.wsb) configuration XML generator for VoidBox."""

from __future__ import annotations

import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from voidbox.core.paths import find_built_exe_dir, get_app_dir, is_frozen


def _default_voidbox_dir() -> str:
    return str(find_built_exe_dir() or get_app_dir())


def _default_python_dir() -> str:
    if not is_frozen():
        cand = Path(sys.executable).resolve().parent
        if (cand / "Lib").is_dir():
            return str(cand)
        base_pref = Path(getattr(sys, "base_prefix", sys.prefix)).resolve()
        if (base_pref / "Lib").is_dir():
            return str(base_pref)
        return str(cand)
    py_exe = shutil.which("python") or shutil.which("py")
    if py_exe:
        cand = Path(py_exe).resolve().parent
        if (cand / "Lib").is_dir():
            return str(cand)
        return str(cand)
    return r"C:\VoidBoxPython"


@dataclass
class WsbConfig:
    host_share_dir: str = r"C:\SandboxShare"
    voidbox_dir: str = ""
    python_dir: str = ""
    standalone_exe_mode: bool = True
    networking: bool = True
    vgpu: bool = False
    clipboard: bool = True
    audio_input: bool = False
    protected_client: bool = True
    auto_launch: bool = True

    def __post_init__(self) -> None:
        if not self.voidbox_dir:
            self.voidbox_dir = _default_voidbox_dir() if self.standalone_exe_mode else str(get_app_dir())
        if not self.standalone_exe_mode and not self.python_dir:
            self.python_dir = _default_python_dir()


def default_wsb_config() -> WsbConfig:
    """Create a default WsbConfig auto-populated with VoidBox paths.

    Defaults to signed-Python mode (standalone_exe_mode=False) whenever main.py is present
    so Windows 11 Smart App Control allows execution inside Windows Sandbox.
    """
    has_source_main = (get_app_dir() / "main.py").is_file()
    standalone_mode = is_frozen() and not has_source_main
    return WsbConfig(
        host_share_dir=r"C:\SandboxShare",
        voidbox_dir=_default_voidbox_dir() if standalone_mode else str(get_app_dir()),
        python_dir="" if standalone_mode else _default_python_dir(),
        standalone_exe_mode=standalone_mode,
        networking=True,
        vgpu=False,
        clipboard=True,
        audio_input=False,
        protected_client=True,
        auto_launch=True,
    )


def _flag(enabled: bool) -> str:
    return "Enable" if enabled else "Disable"


def generate_wsb_xml(cfg: WsbConfig) -> str:
    """Render a valid Windows Sandbox .wsb XML configuration string."""
    host_share_dir = cfg.host_share_dir.strip() or r"C:\SandboxShare"
    voidbox_dir = cfg.voidbox_dir.strip() or (
        _default_voidbox_dir() if cfg.standalone_exe_mode else str(get_app_dir())
    )
    python_dir = cfg.python_dir.strip() or _default_python_dir()

    host_share_clean = host_share_dir.rstrip("\\/")
    mapped_folders: list[tuple[str, str, bool]] = [
        (f"{host_share_clean}\\Samples", r"C:\Users\WDAGUtilityAccount\Desktop\SandboxShare\Samples", True),
        (f"{host_share_clean}\\Reports", r"C:\Users\WDAGUtilityAccount\Desktop\SandboxShare\Reports", False),
        (voidbox_dir, r"C:\Users\WDAGUtilityAccount\Desktop\VoidBox", True),
    ]
    if not cfg.standalone_exe_mode:
        mapped_folders.append((python_dir, r"C:\VoidBoxPython", True))

    lines: list[str] = [
        "<Configuration>",
        f"  <VGpu>{_flag(cfg.vgpu)}</VGpu>",
        f"  <Networking>{_flag(cfg.networking)}</Networking>",
        f"  <ClipboardRedirection>{_flag(cfg.clipboard)}</ClipboardRedirection>",
        f"  <AudioInput>{_flag(cfg.audio_input)}</AudioInput>",
        f"  <ProtectedClient>{_flag(cfg.protected_client)}</ProtectedClient>",
        "  <MappedFolders>",
    ]

    for host_path, sandbox_path, read_only in mapped_folders:
        lines.extend(
            [
                "    <MappedFolder>",
                f"      <HostFolder>{xml_escape(host_path)}</HostFolder>",
                f"      <SandboxFolder>{xml_escape(sandbox_path)}</SandboxFolder>",
                f"      <ReadOnly>{'true' if read_only else 'false'}</ReadOnly>",
                "    </MappedFolder>",
            ]
        )

    lines.append("  </MappedFolders>")

    if cfg.auto_launch:
        logon_cmd = r"C:\Users\WDAGUtilityAccount\Desktop\VoidBox\run_in_sandbox.bat"
        lines.extend(
            [
                "  <LogonCommand>",
                f"    <Command>{xml_escape(logon_cmd)}</Command>",
                "  </LogonCommand>",
            ]
        )

    lines.append("</Configuration>")
    return "\n".join(lines) + "\n"


def write_wsb_file(
    output_path: str,
    cfg: WsbConfig,
    create_share_dir: bool = False,
) -> str:
    """Write the generated .wsb XML to disk (optionally creating host_share_dir) and return its path."""
    if create_share_dir:
        share_dir = Path(cfg.host_share_dir.strip() or r"C:\SandboxShare")
        (share_dir / "Samples").mkdir(parents=True, exist_ok=True)
        (share_dir / "Reports").mkdir(parents=True, exist_ok=True)

    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    xml_text = generate_wsb_xml(cfg)
    out_path.write_text(xml_text, encoding="utf-8")
    return str(out_path.resolve())
