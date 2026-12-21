#!/usr/bin/env python3
"""WinBox 3.x GBK comments and common RouterOS script fields -> UTF-8 (default full scan). Python 3.8+, no third-party packages."""
import argparse
import collections
import datetime
import getpass
import hashlib
import json
import re
import socket
import ssl
import sys
from pathlib import Path

# Common RouterOS v6/v7 configuration menus. Optional packages may be absent.
MENUS = """
/interface /interface/bridge/port /interface/bridge/vlan
/interface/bridge/filter /interface/bridge/nat /interface/bridge/msti
/interface/bridge/host /interface/bridge/settings
/interface/list /interface/list/member /interface/wireguard/peers
/interface/vrrp /interface/ethernet/switch/port /interface/ethernet/switch/rule
/interface/ethernet/switch/vlan /interface/wireless/access-list
/interface/wireless/connect-list /interface/wifi/access-list
/interface/wifi/configuration /interface/wifi/datapath /interface/wifi/security
/interface/wifi/provisioning /caps-man/access-list /caps-man/configuration
/caps-man/provisioning /caps-man/security /caps-man/datapath
/ip/address /ip/route /ip/arp /ip/neighbor/discovery-settings
/ip/firewall/filter /ip/firewall/nat /ip/firewall/mangle /ip/firewall/raw
/ip/firewall/address-list /ip/firewall/layer7-protocol
/ip/dhcp-client /ip/dhcp-server /ip/dhcp-server/lease /ip/dhcp-server/network
/ip/dhcp-server/option /ip/dhcp-server/option/sets /ip/dhcp-relay
/ip/pool /ip/dns/static /ip/dns/adlist /ip/hotspot /ip/hotspot/user
/ip/hotspot/user/profile /ip/hotspot/ip-binding /ip/hotspot/walled-garden
/ip/hotspot/walled-garden/ip /ip/ipsec/peer /ip/ipsec/identity
/ip/ipsec/policy /ip/ipsec/profile /ip/ipsec/proposal /ip/ipsec/mode-config
/ip/vrf /ip/service /ip/socks/access /ip/proxy/access /ip/proxy/direct
/ip/smb/shares /ip/smb/users /ip/traffic-flow/target
/ipv6/address /ipv6/route /ipv6/neighbor /ipv6/pool /ipv6/nd
/ipv6/nd/prefix /ipv6/dhcp-client /ipv6/dhcp-server /ipv6/dhcp-server/binding
/ipv6/firewall/filter /ipv6/firewall/nat /ipv6/firewall/mangle
/ipv6/firewall/raw /ipv6/firewall/address-list
/queue/simple /queue/tree /queue/type /queue/interface
/ppp/secret /ppp/profile /ppp/aaa /ppp/pppoe-server/server
/interface/pppoe-server/server /interface/l2tp-server/server
/routing/table /routing/rule /routing/filter/rule /routing/filter
/routing/bgp/connection /routing/bgp/template /routing/bgp/peer
/routing/ospf/instance /routing/ospf/area /routing/ospf/interface-template
/routing/ospf/network /routing/ospf/interface /routing/bfd/configuration
/routing/rip/instance /routing/rip/interface-template
/system/script /system/scheduler /system/logging /system/logging/action
/system/ntp/client/servers /system/routerboard/settings
/tool/netwatch /tool/traffic-monitor /tool/graphing/interface
/tool/graphing/queue /tool/graphing/resource /tool/e-mail
/snmp/community /user /user/group /user/ssh-keys /radius
/certificate /container /container/mounts /container/envs
/mpls/interface /mpls/ldp/interface /mpls/forwarding-table
""".split()
# Explicit script fields, never probe/write unrelated properties.
SCRIPT_FIELDS = {
    "/system/script": ("source",),
    "/system/scheduler": ("on-event",),
    "/ip/dhcp-client": ("script",),
    "/ipv6/dhcp-client": ("script",),
    "/ip/dhcp-server": ("lease-script",),
    "/ipv6/dhcp-server": ("binding-script",),
    "/ppp/profile": ("on-up", "on-down"),
    "/tool/netwatch": ("up-script", "down-script", "test-script"),
    "/ip/hotspot/user/profile": ("on-login", "on-logout"),
    "/interface/vrrp": ("on-master", "on-backup"),
    "/tool/traffic-monitor": ("on-event",),
}
SCRIPT_TARGETS = {(menu, field) for menu, fields in SCRIPT_FIELDS.items() for field in fields}

HAN = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\U00020000-\U000323af]")


def encode_len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return (n | 0x8000).to_bytes(2, "big")
    if n < 0x200000:
        return (n | 0xC00000).to_bytes(3, "big")
    if n < 0x10000000:
        return (n | 0xE0000000).to_bytes(4, "big")
    return b"\xf0" + n.to_bytes(4, "big")


class APIError(Exception):
    pass


class API:
    def __init__(self, args, password):
        self.sock = socket.create_connection((args.host, args.port), timeout=args.timeout)
        try:
            if args.ssl:
                ctx = ssl.create_default_context(cafile=args.ca)
                self.sock = ctx.wrap_socket(self.sock, server_hostname=args.host)
            # RouterOS 6.43+ login; also accept legacy challenge-response.
            _, done = self.call(b"/login", b"=name=" + args.user.encode(),
                                b"=password=" + password.encode())
            if b"ret" in done:
                digest = hashlib.md5(b"\x00" + password.encode() +
                                     bytes.fromhex(done[b"ret"].decode("ascii"))).hexdigest()
                self.call(b"/login", b"=name=" + args.user.encode(),
                          b"=response=00" + digest.encode("ascii"))
        except BaseException:
            self.sock.close()
            raise

    def exact(self, n):
        if n > 16 * 1024 * 1024:
            raise OSError("API word exceeds safety limit")
        buf = bytearray()
        while len(buf) < n:
            data = self.sock.recv(n - len(buf))
            if not data:
                raise OSError("RouterOS disconnected")
            buf.extend(data)
        return bytes(buf)

    def read_len(self):
        b = self.exact(1)[0]
        if b < 0x80:
            return b
        for mask, prefix, count in [(0xc0, 0x80, 1), (0xe0, 0xc0, 2),
                                    (0xf0, 0xe0, 3)]:
            if b & mask == prefix:
                return ((b & (0xff ^ mask)) << (8 * count)) | int.from_bytes(self.exact(count), "big")
        if b == 0xf0:
            return int.from_bytes(self.exact(4), "big")
        raise OSError("Unsupported API control byte")

    def sentence(self):
        words = []
        while True:
            n = self.read_len()
            if not n:
                return words
            words.append(self.exact(n))

    def call(self, *words):
        self.sock.sendall(b"".join(encode_len(len(w)) + w for w in words) + b"\x00")
        records, errors = [], []
        while True:
            sentence = self.sentence()
            if not sentence:
                continue
            kind, *fields = sentence
            attrs = {}
            for field in fields:
                if field.startswith(b"=") and b"=" in field[1:]:
                    key, val = field[1:].split(b"=", 1)
                    attrs[key] = val
            if kind == b"!re":
                records.append(attrs)
            elif kind == b"!trap":
                errors.append(attrs.get(b"message", b"API error").decode("utf-8", "replace"))
            elif kind == b"!fatal":
                raise OSError(attrs.get(b"message", b"API fatal").decode("utf-8", "replace"))
            elif kind == b"!done":
                if errors:
                    raise APIError("; ".join(errors))
                return records, attrs

    def rows(self, path, item_id=None, field="comment"):
        args = [path.encode() + b"/print", ("=.proplist=.id," + field + ",dynamic" + (",interface" if path == "/ip/dhcp-client" else ",name" if path == "/ppp/profile" else "")).encode("ascii")]
        if item_id is not None:
            args.append(b"?.id=" + item_id)
        return self.call(*args)[0]

    def set_field(self, path, item_id, value, field="comment"):
        self.call(path.encode() + b"/set", b"=.id=" + item_id, ("=" + field + "=").encode("ascii") + value)


def classify(raw, encoding="gbk"):
    if not raw:
        return "empty", None
    try:
        decoded_utf8 = raw.decode("utf-8", "strict")
        if "\ufffd" in decoded_utf8:
            return "replacement_char", None
        return "utf8", None  # includes ASCII; never touch a valid UTF-8 byte sequence
    except UnicodeDecodeError:
        pass
    try:
        decoded = raw.decode(encoding, "strict")
        if decoded.encode(encoding, "strict") != raw or not HAN.search(decoded):
            return "unknown", None
        if any(ord(c) < 32 and c not in "\t\r\n" for c in decoded):
            return "unknown", None
        return "candidate", decoded
    except UnicodeError:
        return "unknown", None


def current(api, path, item_id, field="comment"):
    rows = api.rows(path, item_id, field)
    for row in rows:
        if row.get(b".id") == item_id:
            return row
    return None


def is_dynamic(row):
    return row.get(b"dynamic", b"").lower() in (b"true", b"yes")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("host", help="RouterOS IP or DNS name")
    p.add_argument("-u", "--user", default="admin")
    p.add_argument("-p", "--port", type=int)
    p.add_argument("--ssl", action="store_true", help="API-SSL, verified TLS certificate")
    p.add_argument("--ca", help="CA certificate PEM for API-SSL")
    p.add_argument("--timeout", type=float, default=20)
    p.add_argument("--encoding", choices=["gbk", "gb18030", "big5"], default="gbk")
    p.add_argument("--path", action="append", help="Add a menu path (repeatable)")
    p.add_argument("--only", action="store_true", help="Scan only paths specified with --path")
    p.add_argument("--script-source", action="store_true", help="Compatibility option; system script source is now included by default")
    p.add_argument("--dhcp-script-only", action="store_true", help="Scan only /ip/dhcp-client script (no comments or other menus)")
    p.add_argument("--ppp-up-only", action="store_true", help="Scan PPP profile on-up scripts only")
    p.add_argument("--ppp-script-only", action="store_true", help="Scan PPP profile on-up and on-down scripts only")
    p.add_argument("--ppp-profile", help="Restrict PPP scan to exact profile name, e.g. default")
    p.add_argument("--comments-only", action="store_true", help="Only scan comments, not embedded scripts")
    p.add_argument("--apply", action="store_true", help="Review and confirm before writing")
    p.add_argument("--rollback", type=Path, help="Restore original bytes from a generated JSON backup")
    a = p.parse_args()
    script_only = a.dhcp_script_only or a.ppp_up_only or a.ppp_script_only
    if a.comments_only and (script_only or a.script_source):
        p.error("--comments-only conflicts with script modes")
    if script_only and (a.path or a.only or a.script_source or a.rollback):
        p.error("Script-only modes cannot be combined with --path, --only, --script-source or --rollback")
    if a.ppp_profile and not (a.ppp_up_only or a.ppp_script_only):
        p.error("--ppp-profile requires --ppp-up-only or --ppp-script-only")
    if a.apply and a.rollback:
        p.error("--apply and --rollback cannot be combined")
    if a.script_source and a.only and "/system/script" not in (a.path or []):
        p.error("--script-source with --only requires --path /system/script")
    if a.only and not a.path:
        p.error("--only requires --path")
    if a.ca and not a.ssl:
        p.error("--ca requires --ssl")
    if a.port is None:
        a.port = 8729 if a.ssl else 8728
    paths = list(dict.fromkeys(([] if a.only else MENUS) + (a.path or [])))
    if any(not re.fullmatch(r"/[a-zA-Z0-9-]+(?:/[a-zA-Z0-9-]+)*", x) for x in paths):
        p.error("Invalid menu path")
    # Windows console: don't crash on unusual characters.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    if not a.ssl:
        print("WARNING: API 8728 is unencrypted. Use only a trusted LAN or VPN.")
    api = API(a, getpass.getpass("RouterOS password: "))
    try:
        resource, _ = api.call(b"/system/resource/print", b"=.proplist=version,board-name")
        identity, _ = api.call(b"/system/identity/print", b"=.proplist=name")
        device = {"host": a.host, "identity_hex": identity[0].get(b"name", b"").hex()}
        print("RouterOS:", resource[0].get(b"version", b"?").decode("ascii", "replace"))
        if a.rollback:
            data = json.loads(a.rollback.read_text(encoding="utf-8"))
            if data.get("device") != device:
                raise ValueError("Backup host or device identity does not match")
            changes = data["changes"]
            print("Rollback candidates:", len(changes))
        else:
            counts = collections.Counter()
            changes, skipped_paths = [], []
            targets = [(path, "comment") for path in paths]
            if not a.comments_only:
                targets.extend((menu, field) for menu, fields in SCRIPT_FIELDS.items() if not a.only or menu in paths for field in fields)
            if script_only:
                targets = []
                if a.dhcp_script_only:
                    targets.append(("/ip/dhcp-client", "script"))
                if a.ppp_up_only or a.ppp_script_only:
                    targets.append(("/ppp/profile", "on-up"))
                if a.ppp_script_only:
                    targets.append(("/ppp/profile", "on-down"))
            print("Scan targets:", len(targets), "(comments:", sum(f == "comment" for _, f in targets), "script fields:", sum(f != "comment" for _, f in targets), ")")
            for path, field in targets:
                try:
                    rows = api.rows(path, field=field)
                except APIError as e:
                    skipped_paths.append((path + " " + field, str(e)))
                    continue
                for row in rows:
                    if path == "/ppp/profile" and a.ppp_profile and row.get(b"name") != a.ppp_profile.encode("utf-8"):
                        counts["other_profile"] += 1
                        continue
                    if field != "comment" and field.encode("ascii") not in row:
                        counts["missing_field"] += 1
                        continue
                    raw = row.get(field.encode("ascii"), b"")
                    if is_dynamic(row):
                        counts["dynamic"] += 1
                        continue
                    state, value = classify(raw, a.encoding)
                    counts[state] += 1
                    if state == "replacement_char":
                        print("[REPLACEMENT CHAR]", path, field, row.get(b".id"), "already contains U+FFFD; not safely recoverable")
                    if state == "unknown":
                        print("[UNKNOWN]", path, field, row.get(b".id"), "unrecognized encoding; unchanged")
                    if state != "candidate":
                        continue
                    item_id = row.get(b".id")
                    if not item_id:
                        counts["no_id"] += 1
                        continue
                    new = value.encode("utf-8")
                    print("[CONVERT]", path, field, item_id.decode("ascii"), repr(value) if field == "comment" else "Script candidate; review backup or preview report")
                    changes.append({"path": path, "field": field, "id": item_id.decode("ascii"),
                                    "interface": row.get(b"interface", b"").decode("utf-8", "replace"),
                                    "name": row.get(b"name", b"").decode("utf-8", "replace"),
                                    "name_hex": row.get(b"name", b"").hex(),
                                    "old_hex": raw.hex(), "new_hex": new.hex(), "text": value})
            print("Scan:", dict(counts), "candidates:", len(changes))
            if skipped_paths:
                print("Unavailable/unsupported menus (not modified):")
                for path, why in skipped_paths:
                    print(" ", path, why)
            if changes:
                stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
                preview = Path("routeros_utf8_preview_" + stamp + ".json")
                with preview.open("x", encoding="utf-8") as f:
                    json.dump({"device": device, "changes": changes}, f, ensure_ascii=False, indent=2)
                print("Preview (may contain sensitive script contents; keep private):", preview.resolve())
            if not a.apply:
                print("PREVIEW ONLY. No changes made. Run again with --apply to write.")
                return 0
        if not changes:
            print("Nothing to do.")
            return 0
        if any(c.get("field", "comment") != "comment" for c in changes):
            print("WARNING: Script source may contain byte-sensitive strings, hashes, or protocol data.")
            print("Review source candidates carefully before applying; back up and test scripts individually.")
        if input("Type YES to proceed: ") != "YES":
            print("Cancelled.")
            return 0
        if not a.rollback:
            stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            backup = Path("routeros_utf8_backup_" + stamp + ".json")
            with backup.open("x", encoding="utf-8") as f:
                json.dump({"device": device, "changes": changes}, f, ensure_ascii=False, indent=2)
            print("Original bytes saved to:", backup.resolve())
        success = failures = 0
        for change in changes:
            path, item_id = change["path"], change["id"].encode("ascii")
            field = change.get("field", "comment")
            if field != "comment" and (path, field) not in SCRIPT_TARGETS:
                raise ValueError("Unsupported backup field")
            old = bytes.fromhex(change["old_hex"])
            new = bytes.fromhex(change["new_hex"])
            if a.rollback:
                old, new = new, old
            try:
                row = current(api, path, item_id, field)
                if row is None or is_dynamic(row) or row.get(field.encode("ascii")) != old or (path == "/ppp/profile" and change.get("name_hex") and row.get(b"name", b"").hex() != change["name_hex"]):
                    print("[SKIP: changed/missing]", path, item_id)
                    failures += 1
                    continue
                api.set_field(path, item_id, new, field)
                row = current(api, path, item_id, field)
                if row is None or row.get(field.encode("ascii")) != new:
                    print("[VERIFY FAILED]", path, item_id)
                    failures += 1
                    continue
                success += 1
                print("[OK]", path, field, item_id)
            except APIError as e:
                failures += 1
                print("[FAILED]", path, item_id, str(e))
        print("Verified:", success, "Skipped/failed:", failures)
        return 1 if failures else 0
    finally:
        api.sock.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, APIError, ValueError, KeyboardInterrupt, EOFError) as e:
        print("Stopped:", e, file=sys.stderr)
        sys.exit(1)
