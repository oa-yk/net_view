"""各エージェントの配布物を作る。コミットの版を net_agent.py に入れ、Windows は exe にして、
agent_win / agent_linux / agent_mac の一式と圧縮ファイルを更新する。

    python tools/package_agents.py            作れるものをすべて作る
    python tools/package_agents.py win mac    指定した OS だけ

版は「短いコミット ID」。未コミットの変更があれば「+dirty」を付ける（配る前にコミットすること）。
配布用のフォルダは git の管理外。ソースは、この版を入れる前の net_agent.py と tools/ のファイル。
"""
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def git(*args):
    return subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True, check=True).stdout.strip()


def version():
    dirty = bool(git("status", "--porcelain", "--untracked-files=no"))
    return git("rev-parse", "--short", "HEAD") + ("+dirty" if dirty else "")


def stamped_source(ver, dest_dir, lf=False):
    """版を入れた net_agent.py を dest_dir に書いて、そのパスを返す。"""
    with open(os.path.join(ROOT, "net_agent.py"), "rb") as f:
        text = f.read().decode("utf-8")
    new, n = re.subn(r'^AGENT_VERSION = "[^"]*"', 'AGENT_VERSION = "%s"' % ver, text, count=1, flags=re.M)
    if n != 1:
        raise SystemExit("net_agent.py に AGENT_VERSION が見つかりません")
    if lf:
        new = new.replace("\r\n", "\n")
    path = os.path.join(dest_dir, "net_agent.py")
    with open(path, "wb") as f:
        f.write(new.encode("utf-8"))
    return path


def pack_zip(folder, out):
    if os.path.exists(out):
        os.remove(out)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(os.listdir(folder)):
            if name != "install.log":
                z.write(os.path.join(folder, name), name)


def _unix_mode(info):
    """Windows 上で作ると実行権が落ちるので、導入スクリプトは実行できる印を付ける。"""
    if info.isfile():
        info.mode = 0o755 if info.name.endswith((".sh", ".command")) else 0o644
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def pack_tar(folder, out):
    with tarfile.open(out, "w:gz") as t:
        t.add(folder, arcname=os.path.basename(folder), filter=_unix_mode)


def make_win(ver):
    folder = os.path.join(ROOT, "agent_win", "net_agent_win")
    os.makedirs(folder, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        src = stamped_source(ver, tmp)
        subprocess.run([sys.executable, "-m", "PyInstaller", "--onefile", "--noconfirm", "--console",
                        "--hidden-import", "encodings.idna", "--name", "net_agent", "--distpath", os.path.join(tmp, "dist"),
                        "--workpath", os.path.join(tmp, "work"), "--specpath", tmp, src],
                       check=True, capture_output=True, text=True)
        exe = os.path.join(tmp, "dist", "net_agent.exe")
        shutil.copyfile(exe, os.path.join(folder, "net_agent.exe"))
        os.makedirs(os.path.join(ROOT, "dist"), exist_ok=True)
        prev = os.path.join(ROOT, "dist", "net_agent.exe")
        if os.path.exists(prev):
            shutil.copyfile(prev, os.path.join(ROOT, "dist", "net_agent.prev.exe"))
        shutil.copyfile(exe, prev)
    shutil.copyfile(os.path.join(ROOT, "tools", "install_agent_win.bat"), os.path.join(folder, "install.bat"))
    shutil.copyfile(os.path.join(ROOT, "tools", "README_agent_win.txt"), os.path.join(folder, "README.txt"))
    pack_zip(folder, os.path.join(ROOT, "agent_win", "net_agent_win.zip"))
    return folder


def make_unix(name, ver, files):
    folder = os.path.join(ROOT, "agent_" + name, "net_agent_" + name)
    os.makedirs(folder, exist_ok=True)
    stamped_source(ver, folder, lf=True)
    for src, dst in files:
        shutil.copyfile(os.path.join(ROOT, "tools", src), os.path.join(folder, dst))
        if dst.endswith((".sh", ".command")):
            os.chmod(os.path.join(folder, dst), 0o755)
    pack_tar(folder, os.path.join(ROOT, "agent_" + name, "net_agent_%s.tar.gz" % name))
    return folder


def main(argv):
    want = set(argv) or {"win", "linux", "mac"}
    ver = version()
    print("版:", ver)
    if "win" in want:
        print("Windows:", make_win(ver))
    if "linux" in want:
        print("Linux:", make_unix("linux", ver, [("install_agent.sh", "install.sh")]))
    if "mac" in want:
        print("Mac:", make_unix("mac", ver, [("install_agent_mac.sh", "install.sh"),
                                             ("install_agent_mac.command", "install.command"),
                                             ("README_agent_mac.txt", "README.txt")]))


if __name__ == "__main__":
    main(sys.argv[1:])
