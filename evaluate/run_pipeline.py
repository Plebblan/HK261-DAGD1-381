#!/usr/bin/env python3
"""Run the root evaluator pipeline with strict artifact ownership."""
import argparse, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run-id",required=True)
    p.add_argument("--run-dir",type=Path,required=True)
    p.add_argument("--app",default="custom_1")
    p.add_argument("--sessions",type=Path,required=True)
    a=p.parse_args()
    run_dir=a.run_dir if a.run_dir.is_absolute() else ROOT/a.run_dir
    sessions=a.sessions if a.sessions.is_absolute() else ROOT/a.sessions
    if not run_dir.is_dir(): p.error(f"run directory does not exist: {run_dir}")
    if not sessions.is_file(): p.error(f"session file does not exist: {sessions}")
    commands=[
      [sys.executable,str(ROOT/"evaluate/infer_truth.py"),"--app",a.app,"--run-id",a.run_id,"--sessions",str(sessions)],
      [sys.executable,str(ROOT/"evaluate/generate_suite.py"),"--run-id",a.run_id,"--run-dir",str(run_dir)],
    ]
    for cmd in commands:
        subprocess.run(cmd,cwd=ROOT,check=True)
    print("Pipeline stage complete: white-box truth in evaluate/truth; hypothetical suite in run-dir/generated_suite.")
    print("Runtime evaluation/classification is intentionally a separate stage and must consume observed trace evidence;")
    print("it must not infer TP/FP/TN/FN from the generated expected outcomes alone.")
if __name__=="__main__": main()
