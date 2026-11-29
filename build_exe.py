"""Build script producing standalone dist/VoidBox.exe via PyInstaller."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path


def _ps_quote(path: Path) -> str:
    return "'" + str(path).replace("'", "''") + "'"


def _sign_exe_and_export_cert(exe_path: Path, cer_path: Path) -> bool:
    ps_script = "\n".join(
        [
            "$ErrorActionPreference = 'Stop'",
            "$subject = 'CN=VoidBox Local Dev'",
            "$now = Get-Date",
            "$cert = Get-ChildItem Cert:\\CurrentUser\\My -CodeSigningCert | "
            "Where-Object { $_.Subject -eq $subject -and $_.HasPrivateKey -and $_.NotAfter -gt $now } | "
            "Sort-Object NotAfter -Descending | Select-Object -First 1",
            "if ($null -eq $cert) {",
            "    Write-Host '[SIGN] Creating self-signed CodeSigning certificate (CN=VoidBox Local Dev)...'",
            "    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject "
            "-FriendlyName 'VoidBox Local Dev' -CertStoreLocation Cert:\\CurrentUser\\My "
            "-NotAfter (Get-Date).AddYears(5)",
            "} else {",
            "    Write-Host \"[SIGN] Reusing existing certificate: $($cert.Thumbprint) (Expires: $($cert.NotAfter))\"",
            "}",
            f"Export-Certificate -Cert $cert -FilePath {_ps_quote(cer_path)} -Force | Out-Null",
            f"$sig = Set-AuthenticodeSignature -FilePath {_ps_quote(exe_path)} -Certificate $cert -HashAlgorithm SHA256",
            "if ($null -eq $sig.SignerCertificate -or $sig.Status -eq 'NotSigned') {",
            "    Write-Error \"Signing failed: Status=$($sig.Status) Message=$($sig.StatusMessage)\"",
            "    exit 1",
            "}",
            "Write-Host \"[SIGN] Signed successfully. Thumbprint=$($sig.SignerCertificate.Thumbprint) Status=$($sig.Status)\"",
            "if ($sig.Status -eq 'UnknownError') {",
            "    Write-Host '[SIGN] Note: UnknownError is expected on host when the self-signed cert is not in host Root; Sandbox imports dist\\VoidBox.cer into LocalMachine\\Root.'",
            "}",
        ]
    )
    cmd = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        ps_script,
    ]
    print("[SIGN] Running Authenticode signing via PowerShell...")
    proc = subprocess.run(cmd)
    if proc.returncode != 0:
        print(f"[ERROR] PowerShell signing failed with exit code {proc.returncode}", file=sys.stderr)
        return False
    if not cer_path.is_file():
        print(f"[ERROR] Exported certificate not found: {cer_path}", file=sys.stderr)
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build standalone VoidBox.exe with PyInstaller.")
    parser.add_argument(
        "--no-sign",
        action="store_true",
        help="Skip local PowerShell self-signed Authenticode signing (recommended for CI builds).",
    )
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parent
    spec_path = root / "VoidBox.spec"
    if not spec_path.is_file():
        print(f"[ERROR] Missing spec file: {spec_path}", file=sys.stderr)
        return 1

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--clean",
        "--noconfirm",
        str(spec_path),
    ]
    print("[BUILD] Running:", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=str(root))
    if proc.returncode != 0:
        print(f"[ERROR] PyInstaller failed with exit code {proc.returncode}", file=sys.stderr)
        return proc.returncode

    exe_path = root / "dist" / "VoidBox.exe"
    if not exe_path.is_file():
        print(f"[ERROR] Expected binary not found: {exe_path}", file=sys.stderr)
        return 1

    if args.no_sign:
        print("[BUILD] Skipping Authenticode signing (--no-sign).")
    else:
        cer_path = root / "dist" / "VoidBox.cer"
        if not _sign_exe_and_export_cert(exe_path, cer_path):
            return 1

    runner_src = root / "run_in_sandbox.bat"
    runner_dst = root / "dist" / "run_in_sandbox.bat"
    if runner_src.is_file():
        shutil.copy2(runner_src, runner_dst)
        print(f"[OK] Copied sandbox launcher: {runner_dst}")
    else:
        print(f"[WARN] Missing {runner_src}; skipped copying into dist/", file=sys.stderr)

    size_mb = exe_path.stat().st_size / (1024 * 1024)
    sign_label = "unsigned (--no-sign)" if args.no_sign else "signed"
    print(f"[OK] Built standalone binary ({sign_label}): {exe_path} ({size_mb:.2f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
