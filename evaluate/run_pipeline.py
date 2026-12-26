#!/usr/bin/env python3
"""Compile white-box truth using app-specific adapters, then generate run-scoped GenSuite input."""
import argparse, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run-id",required=True)
    p.add_argument("--run-dir",type=Path,required=True)
    p.add_argument("--app",choices=["custom","crapi","custom_1"],required=True)
    p.add_argument("--sessions",type=Path,help="Optional runtime session JSONL; custom_1 legacy inference requires it.")
    p.add_argument("--enabled-flags",help="Runtime set: ALL by default, NONE, or comma-separated IDs. Run metadata overrides the default when present.")
    p.add_argument("--run-metadata",type=Path,help="Optional run.json/health snapshot containing enabled_flaws.")
    a=p.parse_args()
    run_dir=a.run_dir if a.run_dir.is_absolute() else ROOT/a.run_dir
    if not run_dir.is_dir(): p.error(f"run directory does not exist: {run_dir}")
    if a.app in ("custom","crapi"):
        cmd=[sys.executable,str(ROOT/"evaluate/adapters/infer_app_truth.py"),"--app",a.app,"--run-id",a.run_id,"--run-dir",str(run_dir)]
        if a.enabled_flags is not None: cmd += ["--enabled-flags",a.enabled_flags]
        if a.run_metadata is not None: cmd += ["--run-metadata",str(a.run_metadata if a.run_metadata.is_absolute() else ROOT/a.run_metadata)]
        subprocess.run(cmd,cwd=ROOT,check=True)
    else:
        if not a.sessions: p.error("--sessions is required for --app custom_1")
        sessions=a.sessions if a.sessions.is_absolute() else ROOT/a.sessions
        if not sessions.is_file(): p.error(f"session file does not exist: {sessions}")
        cmd=[sys.executable,str(ROOT/"evaluate/build_ground_truth.py"),"--run-id",a.run_id,"--run-dir",str(run_dir)]
        if a.enabled_flags is not None: cmd += ["--enabled-flags",a.enabled_flags]
        if a.run_metadata is not None: cmd += ["--run-metadata",str(a.run_metadata if a.run_metadata.is_absolute() else ROOT/a.run_metadata)]
        subprocess.run(cmd,cwd=ROOT,check=True)
        subprocess.run([sys.executable,str(ROOT/"evaluate/infer_truth.py"),"--app",a.app,"--run-id",a.run_id,"--sessions",str(sessions)],cwd=ROOT,check=True)
    subprocess.run([sys.executable,str(ROOT/"evaluate/generate_suite.py"),"--run-id",a.run_id,"--run-dir",str(run_dir),"--app",a.app],cwd=ROOT,check=True)
    print("Truth: evaluate/truth/<run_id>/<app>/ (or legacy root for custom_1)")
    print("Hypothetical GenSuite: runs/<run_id>/generated_suite/")
    print("TP/FP/TN/FN still requires matching observed traffic evidence.")
if __name__=="__main__": main()
