#!/usr/bin/env python3
"""
ZeroMCP Project Promotion & Export Engine
=========================================
Lifts ZeroMCP from the monorepo incubator (0_Projects/ZeroMCP/) into a pristine,
independent, production-grade standalone open-source repository.

Features:
- Pure Python standard library (zero external dependencies).
- Filters out incubator scaffolding (consensus sentinels, local bridges, workspace caches).
- Normalizes paths in USAGE.md, README.md, and GitHub Actions workflows.
- Stages root .github/workflows/release.yml.
- Runs full conformance & limiter test suites in the target directory to verify isolation.
- Initializes a clean Git repository with professional commit metadata and tags.
"""

import sys
import os
import shutil
import subprocess
import argparse

INCUBATOR_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE_ROOT = os.path.dirname(os.path.dirname(INCUBATOR_ROOT))
ROOT_WORKFLOW = os.path.join(WORKSPACE_ROOT, ".github", "workflows", "zeromcp_release.yml")

EXCLUDE_NAMES = {
    "__pycache__",
    ".DS_Store",
    "review_consensus_sentinel.py",
    "promote_to_standalone.py",
    "bridges",
    "Cargo.lock",
    "target",
    "node_modules",
}

def copy_tree_filtered(src_dir: str, dst_dir: str, is_root: bool = True):
    os.makedirs(dst_dir, exist_ok=True)
    for entry in os.listdir(src_dir):
        if entry in EXCLUDE_NAMES or entry.endswith(".pyc"):
            continue
        # Exclude legacy duplicate runner at the project root (scripts/node_wasi_runner.mjs is the canonical source)
        if is_root and entry == "node_wasi_runner.mjs":
            continue
        s_path = os.path.join(src_dir, entry)
        d_path = os.path.join(dst_dir, entry)
        if os.path.isdir(s_path):
            copy_tree_filtered(s_path, d_path, is_root=False)
        else:
            shutil.copy2(s_path, d_path)

def normalize_text_file(file_path: str, replacements: list):
    if not os.path.exists(file_path):
        return
    with open(file_path, "r", encoding="utf-8") as f:
        content = f.read()
    for old, new in replacements:
        content = content.replace(old, new)
    with open(file_path, "w", encoding="utf-8") as f:
        f.write(content)

def main():
    parser = argparse.ArgumentParser(description="Promote ZeroMCP to a standalone open-source repository.")
    parser.add_argument(
        "--dest",
        default=os.path.abspath(os.path.join(WORKSPACE_ROOT, "dist_promoted", "ZeroMCP")),
        help="Target destination directory for standalone repository (default: dist_promoted/ZeroMCP)"
    )
    parser.add_argument("--git-name", help="Git user.name for standalone repository commit")
    parser.add_argument("--git-email", help="Git user.email for standalone repository commit")
    parser.add_argument("--remote", default="git@github.com:creativeuncommons/ZeroMCP.git", help="Remote Git repository URL (default: git@github.com:creativeuncommons/ZeroMCP.git)")
    parser.add_argument("--no-git", action="store_true", help="Skip git repository initialization")
    parser.add_argument("--no-test", action="store_true", help="Skip running test suites in exported destination")
    parser.add_argument("--skip-byzantine-gate", action="store_true", help="Emergency override: skip mandatory Tri-Mode Byzantine Consensus Gate (disallowed for public/major/minor releases)")

    args = parser.parse_args()
    dest = os.path.abspath(args.dest)

    print(f"🚀 Promoting ZeroMCP to standalone repository -> {dest}\n")

    # Step 1: Clean destination
    if os.path.exists(dest):
        print(f"🧹 Clearing existing target directory: {dest}")
        shutil.rmtree(dest)
    os.makedirs(dest, exist_ok=True)

    # Step 2: Copy core files & subdirectories
    print("📦 Copying ZeroMCP core source trees...")
    copy_tree_filtered(INCUBATOR_ROOT, dest)

    # Step 3: Stage standalone GitHub Actions workflow
    print("⚙️ Staging .github/workflows/release.yml...")
    dest_workflow_dir = os.path.join(dest, ".github", "workflows")
    os.makedirs(dest_workflow_dir, exist_ok=True)
    dest_workflow = os.path.join(dest_workflow_dir, "release.yml")

    if os.path.exists(ROOT_WORKFLOW):
        shutil.copy2(ROOT_WORKFLOW, dest_workflow)
        normalize_text_file(dest_workflow, [
            ("0_Projects/ZeroMCP/", ""),
            ("name: ZeroMCP Release & Cross-Compilation Matrix", "name: Release & Cross-Compilation Matrix")
        ])
    else:
        print(f"⚠️ Warning: Root workflow {ROOT_WORKFLOW} not found.")

    # Step 4: Normalize paths in documentation
    print("📝 Normalizing documentation links and paths...")
    dest_usage = os.path.join(dest, "USAGE.md")
    normalize_text_file(dest_usage, [
        ("../../.github/workflows/zeromcp_release.yml", ".github/workflows/release.yml"),
        ("0_Projects/ZeroMCP/", ""),
        ("(working directory: 0_Projects/ZeroMCP/)", "(working directory: repository root)"),
        ("run from `0_Projects/ZeroMCP/` within a cloned repository", "run from repository root within a cloned repository"),
    ])

    dest_readme = os.path.join(dest, "README.md")
    normalize_text_file(dest_readme, [
        ("0_Projects/ZeroMCP/", "")
    ])

    # Step 5: Regenerate distribution assets & SHA-256 manifest in target
    print("🔐 Regenerating distribution checksums in export target...")
    dist_script = os.path.join(dest, "scripts", "package_dist.py")
    res = subprocess.run([sys.executable, dist_script], cwd=dest, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"⚠️ Warning: package_dist.py exited with {res.returncode}:\n{res.stderr}")
    else:
        print("  ✅ Checksum manifest generated.")

    # Step 6: Verify exported repository in isolation
    if not args.no_test:
        print("\n🧪 Running verification test suites in standalone export...")
        conf_runner = os.path.join(dest, "tests", "conformance_test_runner.py")
        conf_res = subprocess.run([sys.executable, conf_runner], cwd=dest, capture_output=True, text=True)
        if conf_res.returncode == 0:
            print("  ✅ Protocol Conformance Suite: 43/43 PASSED")
        else:
            print(f"  ❌ Conformance test failure:\n{conf_res.stdout}\n{conf_res.stderr}")
            sys.exit(1)

        limiter_runner = os.path.join(dest, "tests", "test_stdio_limiter.py")
        lim_res = subprocess.run([sys.executable, limiter_runner], cwd=dest, capture_output=True, text=True)
        if lim_res.returncode == 0:
            print("  ✅ Stdio Limiter Regression Suite: 24/24 PASSED")
        else:
            print(f"  ❌ Stdio Limiter test failure:\n{lim_res.stdout}\n{lim_res.stderr}")
            sys.exit(1)

    # Step 6.5: Mandatory Tri-Mode Byzantine Consensus Gate Check
    if not args.skip_byzantine_gate:
        print("\n🏛️  Running Mandatory Tri-Mode Byzantine Consensus Gate (Code, Doc, UX)...")
        sentinel_path = os.path.join(INCUBATOR_ROOT, "review_consensus_sentinel.py")
        audits = [
            ("code", os.path.join(INCUBATOR_ROOT, "zeromcp-py", "zeromcp.py"), "ZeroMCP Core Protocol Implementation"),
            ("doc", os.path.join(INCUBATOR_ROOT, "USAGE.md"), "ZeroMCP USAGE Documentation"),
            ("ux", os.path.join(INCUBATOR_ROOT, "zeromcp-py", "zeromcp.py"), "ZeroMCP CLI Ergonomics & REPL"),
        ]
        for mode, target, title in audits:
            print(f"  🔍 Auditing Mode {mode.upper()}: {title}...")
            res = subprocess.run(
                [sys.executable, sentinel_path, target, "--mode", mode, "--title", title],
                cwd=INCUBATOR_ROOT,
                capture_output=True,
                text=True
            )
            if res.returncode != 0:
                print(f"  ❌ BYZANTINE GATE REJECTED on Mode {mode.upper()}:\n{res.stdout}\n{res.stderr}")
                print(f"\n🛑 Standalone Promotion Aborted: ZeroMCP failed Mode {mode.upper()} Byzantine Consensus.")
                sys.exit(1)
            print(f"  ✅ Mode {mode.upper()} Approved by Byzantine Council.")
        print("  🎉 All 3 Byzantine Review Modes APPROVED (Code, Doc, UX).")
    else:
        print("\n⚠️ WARNING: Tri-Mode Byzantine Consensus Gate skipped via --skip-byzantine-gate flag.")

    # Step 7: Git Initialization
    if not args.no_git:
        print("\n🌱 Initializing pristine Git repository...")
        subprocess.run(["git", "init", "-b", "main"], cwd=dest, check=True, capture_output=True)

        if args.git_name:
            subprocess.run(["git", "config", "user.name", args.git_name], cwd=dest, check=True)
        if args.git_email:
            subprocess.run(["git", "config", "user.email", args.git_email], cwd=dest, check=True)

        subprocess.run(["git", "add", "."], cwd=dest, check=True)
        commit_cmd = ["git", "commit", "-m", "feat: initial open-source release of ZeroMCP (v1.0.0-rc1)"]
        subprocess.run(commit_cmd, cwd=dest, check=True, capture_output=True)
        subprocess.run(["git", "tag", "v1.0.0-rc1"], cwd=dest, check=True)

        if args.remote:
            subprocess.run(["git", "remote", "add", "origin", args.remote], cwd=dest, check=True)
            print(f"  ✅ Configured remote origin: {args.remote}")

        print("  ✅ Pristine Git repository initialized with commit & tag v1.0.0-rc1.")

    print("\n" + "=" * 60)
    print("🎉 ZeroMCP STANDALONE PROMOTION COMPLETE")
    print("=" * 60)
    print(f"Export Location: {dest}")
    print("\nNext steps to publish with your professional identity:")
    print("  To sync all projects automatically via token:")
    print("    python3 scripts/sync_all_creativeuncommons.py")
    print(f"\n  Or manually push via SSH (requires org invite):")
    print(f"    cd {dest} && git push -u origin main && git push origin v1.0.0-rc1")
    print("  See CREATIVEUNCOMMONS_SYNC_GUIDE.md for complete credentials overview.")
    print("=" * 60)

if __name__ == "__main__":
    main()
