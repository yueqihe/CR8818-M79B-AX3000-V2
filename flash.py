"""Windows TTL installer for the audited CR8818 RA80V2 image."""
import hashlib
import ipaddress
import re
import secrets
import socket
import subprocess
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import serial
from serial.tools import list_ports

ROOT = Path(__file__).resolve().parent
VERSION = "1.0.37"
PACKAGE_BUILD = f"{VERSION} OTA"
IMAGE = "RA80V2-1.0.37-CR8818-project-OTA.ubi"
IMAGE_PEBS = 194
ERASEBLOCK = 131072
IMAGE_SHA = "01ee0d5a3ce76f52d7a501e0e17dbe36052761563da5a5c4ef21bba97dd4284d"
IMAGE_MD5 = "a0b2820c1b0c8c2060fa7faecf8471a0"
IMAGE_VOLUMES = ("afa2f37965ccb0bda334b195628235a1", "85c5aa8bd1a3a552f80736b9b9de6a92")
BDF_MD5 = "dc2642d0bd3873269f72b073523c4e9c"
VOLUMES = {
    "1.0.34": {
        ("667c3ed7cd808e31f6e4bc97fd104e81", "c4c9e64b8227643cd1ad5cdf72c9e537"),
        ("667c3ed7cd808e31f6e4bc97fd104e81", "e33c5dcaee28c7e8132c14972ab54389"),
    },
    VERSION: {
        ("afa2f37965ccb0bda334b195628235a1", "8fa3ccd7d967b3af5df44520abfd74fa"),
        IMAGE_VOLUMES,
    },
}
SLOTS = ("rootfs", "rootfs_1")
SLOT_BYTES = 30 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(port, script, timeout=12):
    tag = "CRFLASH_" + secrets.token_hex(6)
    port.reset_input_buffer()
    line = (
        "\r" + r"printf '\n%s\n' " + tag + "_START; ( " + script + " ); "
        + r"printf '\n%s %s\n' " + tag + "_END $?" + "\r"
    )
    require(len(line) <= 480, "串口命令超过设备命令行长度")
    port.write(line.encode("ascii"))
    data = bytearray()
    pattern = re.compile(
        rb"(?ms)^" + tag.encode() + rb"_START\r*\n(.*?)^"
        + tag.encode() + rb"_END (\d+)\r*$"
    )
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        data.extend(port.read(port.in_waiting or 1))
        match = pattern.search(data)
        if match:
            output = match[1].decode("utf-8", "replace").replace("\r", "").strip()
            require(match[2] == b"0", "路由器命令返回错误 " + match[2].decode() + "\n" + output[-900:])
            return output
    raise RuntimeError("TTL 等待超时。请确认串口已进入 Linux root shell，并查看路由器当前状态。")


def probe(port):
    command(port, (
        "test \"$(id -u)\" = 0 && command -v mtd >/dev/null && command -v curl >/dev/null && "
        'grep -q \'^mtd18: 01e00000 00020000 "rootfs"$\' /proc/mtd && '
        'grep -q \'^mtd19: 01e00000 00020000 "rootfs_1"$\' /proc/mtd && '
        'grep -q \'^mtd13: 00100000 00020000 "0:ART"$\' /proc/mtd'
    ))
    command(port, (
        'test "$(bdata get model)" = CR8818 && '
        "grep -q 'cnss2.bdf_integrated=0x23 ' /proc/cmdline && "
        "grep -aq 'IPQ5018/AP-MP03.3' /sys/firmware/devicetree/base/model"
    ))
    output = command(port, (
        'echo ACTIVE=$(cat /sys/class/ubi/ubi0/mtd_num) && echo LAN=$(uci -q get network.lan.ipaddr) && '
        'echo FLAGS=$(nvram get flag_boot_rootfs) && echo ART=$(md5sum /dev/mtd13ro | cut -d" " -f1)'
    ))
    fields = dict(re.findall(r"(?m)^(ACTIVE|LAN|FLAGS|ART)=(\S+)$", output))
    require(fields.get("ACTIVE") in ("18", "19"), "运行槽无法识别")
    slot = int(fields["ACTIVE"]) - 18
    require(fields.get("FLAGS") == str(slot), "当前启动标记和运行槽不同")
    require(re.fullmatch("[0-9a-f]{32}", fields.get("ART", "")), "无法校验本机 ART")
    lan = str(ipaddress.IPv4Address(fields["LAN"]))
    state = command(port, "cat /proc/cmdline; grep -E 'option (HARDWARE|ROM) ' /usr/share/xiaoqiang/xiaoqiang_version")
    require("ubi.mtd=" + SLOTS[slot] + " " in state, "启动参数和 UBI 运行槽不同")
    if "HARDWARE 'CR8818'" in state and "ROM '6.20.58'" in state:
        return slot, lan, fields["ART"], "stock"
    version = re.search(r"(?m)^\s*option ROM '([^']+)'$", state)
    require("HARDWARE 'RA80V2'" in state and version and version[1] in VOLUMES,
            "仅支持 CR8818 原厂 6.20.58 及本项目已验证的移植版")
    version = version[1]
    files = ("/dev/ubi0_0", "/dev/ubi0_1", "/lib/firmware/IPQ5018/bdwlan.b23")
    response = command(port, "md5sum " + " ".join(files), 45)
    hashes = dict((path, digest) for digest, path in re.findall(r"(?m)^([0-9a-f]{32})\s+(\S+)$", response))
    volume_hashes = tuple(hashes.get(path) for path in files[:2])
    require(volume_hashes in VOLUMES[version]
            and hashes.get(files[2]) == BDF_MD5, "V2 固件或无线文件校验不符")
    installed_build = PACKAGE_BUILD if volume_hashes == IMAGE_VOLUMES else version
    return slot, lan, fields["ART"], installed_build


def computer_address(router):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as address_probe:
        address_probe.connect((router, 9))
        return address_probe.getsockname()[0]


def encrypt_settings(archive):
    import base64

    code = (
        "Add-Type -AssemblyName System.Security; "
        "$data=[Convert]::FromBase64String([Console]::ReadLine()); "
        "$result=[Security.Cryptography.ProtectedData]::Protect($data,$null,"
        "[Security.Cryptography.DataProtectionScope]::CurrentUser); "
        "[Convert]::ToBase64String($result)"
    )
    result = subprocess.check_output(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", code],
        input=base64.b64encode(archive) + b"\n", timeout=35,
    )
    return base64.b64decode(result.strip(), validate=True)


def check_inactive(port, active):
    target = 1 - active
    mtd = 18 + target
    guard = (
        f'test "$(cat /sys/class/ubi/ubi0/mtd_num)" = {18 + active} && '
        f'test "$(nvram get flag_boot_rootfs)" = {active} && '
        f'test "$(cat /sys/class/mtd/mtd{mtd}/bad_blocks)" = 0 && '
        'for item in /sys/class/ubi/ubi[0-9]/mtd_num; do '
        f'[ "$(cat "$item")" != {mtd} ] || exit 1; done'
    )
    command(port, guard)
    return target


def standby_is_blank(port):
    digest = hashlib.md5(b"\xff" * SLOT_BYTES).hexdigest()
    result = command(port, "md5sum /dev/mtd19ro", 60)
    return f"{digest}  /dev/mtd19ro" in result.splitlines()


def flash_inactive(port, state, destination, image, host):
    active, router, _, _ = state
    target = 1 - active
    mtd = 18 + target
    label = SLOTS[target]
    received = {}
    prefix = "/" + secrets.token_hex(12)
    temp = "/tmp/cr8818-" + prefix[1:]

    class Transfer(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.client_address[0] != router or self.path != prefix + "/image":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(image)))
            self.end_headers()
            self.wfile.write(image)

        def do_PUT(self):
            name = self.path[len(prefix) + 1:]
            limits = {"slot": SLOT_BYTES, "cfg": 4 * 1024 * 1024}
            size = int(self.headers.get("Content-Length", "0"))
            if (self.client_address[0] != router or self.path != prefix + "/" + name
                    or name not in limits or not 0 < size <= limits[name]):
                self.send_error(400)
                return
            data = self.rfile.read(size)
            if len(data) != size:
                self.send_error(400)
                return
            received[name] = data
            self.send_response(201)
            self.end_headers()

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer((host, 19087), Transfer) as server:
        Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://{host}:{server.server_port}{prefix}"
        try:
            command(port, f"umask 077; mkdir {temp}; test -d {temp}")
            check_inactive(port, active)
            space = command(port, "df -k /tmp | tail -1")
            require(int(space.split()[3]) >= SLOT_BYTES // 1024 + 6144, "路由器 /tmp 空间不足")
            result = command(port, (
                f"dd if=/dev/mtd{mtd}ro of={temp}/slot bs=131072 count=240 2>/dev/null && "
                f"md5sum {temp}/slot && curl -fSs --max-time 60 -T {temp}/slot {url}/slot && rm {temp}/slot"
            ), 95)
            old_slot = received.pop("slot")
            require(len(old_slot) == SLOT_BYTES and hashlib.md5(old_slot).hexdigest() in result, "槽备份校验失败")
            (destination / f"slot{target}-{datetime.now():%H%M%S}.bin").write_bytes(old_slot)
            if not (destination / "config.tar.gz.dpapi").exists():
                result = command(port, (
                    f"umask 077; tar -czf {temp}/cfg -C /data etc/config && md5sum {temp}/cfg && "
                    f"curl -fSs --max-time 25 -T {temp}/cfg {url}/cfg && rm {temp}/cfg"
                ), 35)
                archive = received.pop("cfg")
                require(hashlib.md5(archive).hexdigest() in result, "配置备份校验失败")
                (destination / "config.tar.gz.dpapi").write_bytes(encrypt_settings(archive))
            print(f"槽 {target} 备份已保存。正在传输固件。", flush=True)
            result = command(port, (
                f"curl -fSs --max-time 60 -o {temp}/image {url}/image && md5sum {temp}/image"
            ), 75)
            require(IMAGE_MD5 in result, "上传镜像校验失败")
            check_inactive(port, active)
            print(f"正在写入槽 {target}，请保持供电。", flush=True)
            command(port, f"mtd -q -e {label} write {temp}/image {label} && sync", 180)
            result = command(port, f"dd if=/dev/mtd{mtd}ro bs={ERASEBLOCK} count={IMAGE_PEBS} 2>/dev/null | md5sum", 60)
            require(IMAGE_MD5 in result, "闪存回读校验失败，启动槽保持当前选择")
            print(f"槽 {target} 闪存回读通过。", flush=True)
            command(port, f"rm {temp}/image && rmdir {temp}")
        finally:
            server.shutdown()
    return target


def boot_and_verify(port, state, target, out):
    active, _, art, system = state
    require(active != target, "目标已经在运行")
    flags = (
        "nvram set flag_ota_reboot=0 && nvram set flag_boot_success=1 && "
        "nvram set flag_try_sys1_failed=0 && nvram set flag_try_sys2_failed=0 && "
        f"nvram set flag_boot_rootfs={target} && nvram set flag_last_success={target} && "
    )
    if system == "stock":
        flags += "nvram set flag_format_overlay=1 && "
    command(port, flags + "nvram commit && sync")
    print(f"等待槽 {target} 重启和无线驱动加载。", flush=True)
    port.reset_input_buffer()
    port.write(b"reboot\r")
    end = time.monotonic() + 185
    pending = b""
    kernel_started = False
    with out.open("wb") as log:
        while time.monotonic() < end:
            chunk = port.read(port.in_waiting or 1)
            if not chunk:
                continue
            log.write(chunk)
            pending = (pending + chunk)[-4096:]
            kernel_started = kernel_started or b"Kernel command line:" in pending
            require(b"Kernel panic - not syncing" not in pending, "新槽出现内核 panic，后续覆盖已中止")
            if kernel_started and b"BDF IPQ5018/bdwlan.b23 size 131072" in pending:
                break
        else:
            raise RuntimeError("启动日志未确认 BDF 加载，后续覆盖已中止")
    end = time.monotonic() + 145
    while time.monotonic() < end:
        try:
            # Early boot output can leave an incomplete command on the serial console.
            port.write(b"\x03\r")
            time.sleep(0.4)
            next_state = probe(port)
            require(next_state[0] == target and next_state[2:] == (art, PACKAGE_BUILD), "新槽启动身份或 ART 校验不符")
            lan = next_state[1]
            ready = command(port, (
                f"curl -fsS --max-time 4 http://{lan}/cgi-bin/luci/api/xqsystem/init_info "
                "| jsonfilter -e '@.hardware'"
            ), 8)
            require("RA80V2" in ready.splitlines(), "管理服务还未就绪")
            command(port, 'iw dev wl1 info | grep -q "type AP" && iw dev wl0 info | grep -q "type AP"')
            print(f"槽 {target} 已通过启动校验。后台 http://{lan}/", flush=True)
            return next_state
        except RuntimeError:
            time.sleep(3)
    raise RuntimeError("新槽未通过管理服务和镜像验收，后续覆盖已中止")


def install(port, state, selection, work, image, host):
    if selection == "1":
        target = flash_inactive(port, state, work, image, host)
        return boot_and_verify(port, state, target, work / f"boot-slot{target}.log")

    if state[0] == 0 or state[3] != PACKAGE_BUILD:
        original_lan = state[1]
        target = flash_inactive(port, state, work, image, host)
        state = boot_and_verify(port, state, target, work / f"boot-slot{target}.log")
        if state[1] != original_lan:
            host = ask_host(state[1])
    if state[0] == 1:
        target = flash_inactive(port, state, work, image, host)
        state = boot_and_verify(port, state, target, work / "boot-primary.log")

    require(state[0] == 0 and state[3] == PACKAGE_BUILD, "主槽新版未启动，保留备用槽内容")
    check_inactive(port, 0)
    require(command(port, "nvram get flag_last_success").splitlines()[-1] == "0", "上次成功启动的标记未指向主槽")
    command(port, "mtd erase rootfs_1 && sync", 120)
    require(standby_is_blank(port), "备用槽清空回读校验失败")
    print("主槽已启动新版，备用槽已清空。")
    return state


def ask_host(router):
    guess = computer_address(router)
    return str(ipaddress.IPv4Address(input(f"Windows LAN 地址 [{guess}] ") or guess))


def run_install(selection):
    image = (ROOT / IMAGE).read_bytes()
    require(len(image) == ERASEBLOCK * IMAGE_PEBS and hashlib.sha256(image).hexdigest() == IMAGE_SHA,
            "刷机镜像校验失败")
    ports = [item.device for item in list_ports.comports()]
    require(ports, "没有检测到串口")
    print("串口 " + ", ".join(ports))
    chosen = (input(f"串口 [{ports[0]}] ") or ports[0]).upper()
    require(chosen in ports, "请选择列表中的串口")
    port = serial.Serial(port=None, baudrate=115200, timeout=0.12, write_timeout=2)
    port.dtr = port.rts = False
    port.port = chosen
    with port:
        state = probe(port)
        active, lan, _, system = state
        print(f"检测到 CR8818，当前系统 {system}，槽 {active}，管理地址 {lan}。")
        if selection == "3":
            target = check_inactive(port, active)
            print(f"只读检查通过。可写入的非活动槽为 {target}，未写入闪存。")
            return
        require(selection != "1" or system != PACKAGE_BUILD,
                "当前已运行本包版本。无需重刷，已有旧槽会保留。")
        if selection == "2" and system == PACKAGE_BUILD and active == 0 and standby_is_blank(port):
            print("已从主槽运行本包版本，备用槽为空。")
            return
        if system == "stock":
            print("首次从原厂启动移植版会重置共享配置区。先备份再切槽。")
        host = ask_host(lan)
        if input("输入 YES 开始刷写 ") != "YES":
            return
        work = ROOT / "backups" / (datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2))
        work.mkdir(parents=True)
        state = install(port, state, selection, work, image, host)
        print(f"刷写完成。后台 http://{state[1]}/ 备份在 {work}")


def main():
    while True:
        print(f"\nCR8818 M79 B / AX3000 V2 {PACKAGE_BUILD} Windows TTL 刷机")
        print("仅一台 CR8818 M79 B 实机验证，其他 8808 B 板待测。")
        print("1. 安装到空闲槽，保留旧系统")
        print("2. 覆盖旧系统，只保留新版主槽")
        print("3. 只读检查")
        print("0. 退出")
        try:
            choice = input("选择操作 ")
            if choice == "0":
                return
            if choice in ("1", "2", "3"):
                run_install(choice)
        except EOFError:
            return
        except (RuntimeError, OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
            print(f"操作中止。{error}")
            print("若已开始写入，请查看本次备份目录和串口日志，确认当前启动槽。")


if __name__ == "__main__":
    main()
