#!/usr/bin/env python3
"""Cliente SRP-6a + WebSocket TLS :9016 de ajconfd (AmpliFi Alien).

Protocolo (extraído de la APK 1.22.4 y de libuhcpp.so / ajconfd):
  - TLS al puerto 9016, WebSocket ``GET /`` con subprotocolo ``uh-ws-proto``.
    La app usa TLS sin verificar certificado ni hostname y path raíz ``/``.
  - Antes del login: ``getProperty Unsecure.InitialSetupDone`` en texto JSON.
  - Login ``Auth.SrpServerAuth`` con usuario ``admin``, SRP-6a (N RFC 5054 de
    2048 bits, g=2, SHA-256). La app envía ``caps=1``; si el servidor responde
    ``caps != 0`` activa SecretStream XChaCha20-Poly1305 con clave SHA256(S) y
    TODAS las tramas posteriores van en binario cifrado:
      primer frame del sentido: 0x01 || header (24 B) || encrypt(JSON, ad=0x01)
      frames siguientes:        0x01 || encrypt(JSON, ad=0x01)
      encrypt = tag_cifrado (1 B) || ciphertext || MAC (16 B)
    El primer mensaje cifrado del cliente es ``ClusterNode.SetPeerCaps``.
  - ``seqId`` es entero positivo y la respuesta debe traer el mismo; se
    ignoran señales/otras respuestas con distinto ``seqId`` y se informa de
    errores RPC del payload.

Modos de seguridad:
  --read-only  solo permite login, el handshake ClusterNode.SetPeerCaps (solo
               metadatos de sesión en memoria) y lecturas Device.Get* de la
               lista blanca; cualquier otro método se rechaza antes de enviarlo.




Uso:
  python3 scripts/srp9016.py --host <ROUTER_IP> [--port 9016] [--caps 1]
      [--read-only] [--skip-setup-check] [--skip-peer-caps]
      [--method GetWifiClientList] [--skip-read]
      [--root-check | --run-iperf-args '["-s","-p","5201","-1","-F","..."]']
      [--iperf-timeout 60] [--debug]

La contraseña se toma de ``SRP9016_PASSWORD``, de stdin (una línea) o por
teclado con getpass; nunca se imprime ni se escribe en logs. Si se pasa como
argumento posicional, evítalo en el historial del shell.
"""
import argparse
import base64
import hashlib
import json
import os
import secrets
import socket
import ssl
import sys
import time

try:
    from srp9016_crypto import SecretStreamChannel, SecretStreamError
except ImportError:  # carga como módulo desde otra carpeta
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from srp9016_crypto import SecretStreamChannel, SecretStreamError

N_HEX = (
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050"
    "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50"
    "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8"
    "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B"
    "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748"
    "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6"
    "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6"
    "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73"
)
N = int(N_HEX, 16)
G = 2
HASH_LEN = 32
PAD_LEN = 256
PBKDF2_ITERS = 42000

AUTH_IFACE = "com.ubnt.UnifiHome.Auth"
DEVICE_IFACE = "com.ubnt.UnifiHome.Device"
UNSECURE_IFACE = "com.ubnt.UnifiHome.Unsecure"
CLUSTERNODE_IFACE = "com.ubnt.UnifiHome.ClusterNode"
DEFAULT_USER = "admin"
DEFAULT_CAPS = 1

READ_ONLY_DEVICE_METHODS = frozenset({
    "GetAdminsConnectedCount",
    "GetWifiClientList",
    "GetWifiClientCount",
})
READ_ONLY_CALLS = frozenset({
    (AUTH_IFACE, "SrpServerAuth"),
    (CLUSTERNODE_IFACE, "SetPeerCaps"),  # handshake de sesión, no configura el router
} | {(DEVICE_IFACE, m) for m in READ_ONLY_DEVICE_METHODS})
READ_ONLY_PROPERTIES = frozenset({(UNSECURE_IFACE, "InitialSetupDone")})


class ReadOnlyViolation(PermissionError):
    """Método bloqueado por --read-only antes de enviar ninguna trama."""


def check_call_allowed(read_only, iface, method):
    if read_only and (iface, method) not in READ_ONLY_CALLS:
        raise ReadOnlyViolation(
            f"--read-only bloqueó {iface}.{method}: solo se permiten login, "
            "ClusterNode.SetPeerCaps y lecturas Device.GetAdminsConnectedCount/"
            "GetWifiClientList/GetWifiClientCount"
        )


def check_property_allowed(read_only, iface, prop):
    if read_only and (iface, prop) not in READ_ONLY_PROPERTIES:
        raise ReadOnlyViolation(
            f"--read-only bloqueó getProperty {iface}.{prop}"
        )


def bn2bin(n):
    """Bytes big-endian mínimos, como BN_bn2bin()."""
    if n < 0:
        raise ValueError("BN negativo")
    length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, "big") if length else b""


def pad256(n):
    return n.to_bytes(PAD_LEN, "big")


def sha256(data):
    return hashlib.sha256(data).digest()


def h_num(n):
    return int.from_bytes(sha256(bn2bin(n)), "big")


def h_padded(a, b):
    return int.from_bytes(sha256(pad256(a) + pad256(b)), "big")


def b64_int(n):
    return base64.b64encode(bn2bin(n)).decode("ascii")


def b64decode_any(s):
    if isinstance(s, str):
        s = s.encode("ascii")
    s = b"".join(s.split())
    s += b"=" * (-len(s) % 4)
    return base64.b64decode(s)


def compute_srp(password, user, salt_b64, b_b64):
    """Calcula A, M1 y el HAMK esperado a partir de B y la salt del servidor."""
    salt_bytes = b64decode_any(salt_b64)
    salt = int.from_bytes(salt_bytes, "big")
    # El servidor usa BN_bn2bin(salt): bytes mínimos sin ceros a la izquierda.
    salt_min = bn2bin(salt)
    B = int.from_bytes(b64decode_any(b_b64), "big")
    if B % N == 0:
        raise ValueError("Bad B: B mod N == 0")

    # x: PBKDF2-HMAC-SHA256(password, salt, 42000, 32), luego
    # tmp = SHA256(user + ":" + dk), x = SHA256(salt_min + tmp)
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt_min, PBKDF2_ITERS, dklen=32
    )
    inner = sha256(user.encode("utf-8") + b":" + dk)
    x = int.from_bytes(sha256(salt_min + inner), "big")

    # a aleatorio de 256 bits (BN_rand(256) en el cliente C).
    a = secrets.randbits(256) or 1
    A = pow(G, a, N)
    if A % N == 0:
        raise ValueError("Bad A: A mod N == 0")

    k = h_padded(N, G)
    u = h_padded(A, B)
    gx = pow(G, x, N)
    base = (B - (k * gx)) % N
    if base == 0:
        raise ValueError("S == 0: B - k*g^x mod N es cero")
    S = pow(base, a + (u * x), N)
    K = sha256(bn2bin(S))

    # M1 = SHA256((H(N) xor H(g)) || H(user) || salt || A || B || K)
    h_n = sha256(bn2bin(N))
    h_g = sha256(bn2bin(G))
    xor_ng = bytes(p ^ q for p, q in zip(h_n, h_g))
    h_user = sha256(user.encode("utf-8"))
    m1_digest = sha256(
        xor_ng + h_user + bn2bin(salt) + bn2bin(A) + bn2bin(B) + K
    )
    M1 = int.from_bytes(m1_digest, "big")
    hamk_digest = sha256(bn2bin(A) + bn2bin(M1) + K)
    expected_hamk = int.from_bytes(hamk_digest, "big")

    return {
        "A": A,
        "B": B,
        "salt": salt,
        "K": K,
        "M1": M1,
        "expected_hamk": expected_hamk,
    }


class SocketReader:
    """Lector con buffer para no perder bytes que llegan junto al handshake."""

    def __init__(self, sock, timeout):
        self.sock = sock
        self.sock.settimeout(timeout)
        self.buf = bytearray()

    def _fill(self):
        chunk = self.sock.recv(4096)
        if not chunk:
            raise ConnectionError("El servidor cerró la conexión")
        self.buf.extend(chunk)

    def read_exact(self, n):
        while len(self.buf) < n:
            self._fill()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read_until(self, sep):
        while True:
            idx = self.buf.find(sep)
            if idx >= 0:
                end = idx + len(sep)
                out = bytes(self.buf[:end])
                del self.buf[:end]
                return out
            if len(self.buf) > 65536:
                raise ValueError("Cabecera HTTP demasiado grande")
            self._fill()


class WS:
    def __init__(self, reader, timeout, debug=False, read_only=False):
        self.reader = reader
        self.sock = reader.sock
        self.timeout = timeout
        self.debug = debug
        self.read_only = read_only
        self.channel = None
        self.frag_opcode = None
        self.fragments = []

    def enable_encryption(self, key):
        if self.channel is not None:
            raise RuntimeError("El canal cifrado ya está activo")
        self.channel = SecretStreamChannel(key)
        if self.debug:
            print("[debug] cifrado SecretStream caps=1 activado", file=sys.stderr)

    def _send_frame(self, opcode, payload=b""):
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        header = bytearray([0x80 | (opcode & 0x0F)])
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header.extend(n.to_bytes(2, "big"))
        else:
            header.append(0x80 | 127)
            header.extend(n.to_bytes(8, "big"))
        key = os.urandom(4)
        header.extend(key)
        masked = bytes(payload[i] ^ key[i % 4] for i in range(n))
        self.sock.sendall(bytes(header) + masked)

    def send_json(self, obj):
        text = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
        if self.channel is not None:
            frame = self.channel.encrypt_frame(text.encode("utf-8"))
            if self.debug:
                print(
                    f"[debug] TX BIN caps=1 ({len(frame)} B): {text}",
                    file=sys.stderr,
                )
            self._send_frame(2, frame)
        else:
            if self.debug:
                print(f"[debug] TX TEXT: {text}", file=sys.stderr)
            self._send_frame(1, text.encode("utf-8"))

    def _recv_message(self):
        """Devuelve (opcode, payload_bytes) para tramas de datos completas."""
        while True:
            b0, b1 = self.reader.read_exact(2)
            fin = bool(b0 & 0x80)
            opcode = b0 & 0x0F
            masked = bool(b1 & 0x80)
            length = b1 & 0x7F
            if length == 126:
                length = int.from_bytes(self.reader.read_exact(2), "big")
            elif length == 127:
                length = int.from_bytes(self.reader.read_exact(8), "big")
            if length > 16 * 1024 * 1024:
                raise ValueError(f"Trama WebSocket demasiado grande: {length}")
            mask = self.reader.read_exact(4) if masked else None
            data = self.reader.read_exact(length)
            if mask:
                data = bytes(data[i] ^ mask[i % 4] for i in range(length))

            if opcode == 9:  # ping
                self._send_frame(10, data)
                continue
            if opcode == 10:  # pong
                continue
            if opcode == 8:  # close
                code = int.from_bytes(data[:2], "big") if len(data) >= 2 else None
                reason = data[2:].decode("utf-8", "replace") if len(data) > 2 else ""
                raise ConnectionError(f"WebSocket cerrado (code={code}): {reason}")
            if opcode in (0, 1, 2):
                if opcode != 0:
                    self.frag_opcode = opcode
                    self.fragments = [data]
                elif self.frag_opcode is None:
                    raise RuntimeError("Trama WebSocket de continuación sin inicio")
                else:
                    self.fragments.append(data)
                if not fin:
                    continue
                out_opcode = self.frag_opcode
                payload = b"".join(self.fragments)
                self.fragments = []
                self.frag_opcode = None
                return out_opcode, payload
            # Opcodes desconocidos: se ignoran.

    def recv_json(self, deadline):
        while True:
            remain = deadline - time.monotonic()
            if remain <= 0:
                raise TimeoutError("Tiempo de espera agotado esperando respuesta")
            self.sock.settimeout(max(0.05, min(remain, self.timeout)))
            opcode, payload = self._recv_message()
            if opcode == 2:
                if self.channel is None:
                    raise RuntimeError(
                        "RX binaria recibida sin cifrado caps=1 activo"
                    )
                try:
                    plaintext = self.channel.decrypt_frame(payload)
                except SecretStreamError as exc:
                    raise RuntimeError(
                        f"Error al descifrar trama caps=1: {exc}"
                    ) from exc
                try:
                    text = plaintext.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise RuntimeError(
                        "La trama descifrada no es UTF-8 válido"
                    ) from exc
                if self.debug:
                    print(f"[debug] RX BIN caps=1: {text}", file=sys.stderr)
            elif opcode == 1:
                if self.channel is not None:
                    raise RuntimeError(
                        "RX de texto recibida con sesión cifrada caps=1; "
                        "el servidor debe responder en binario cifrado"
                    )
                text = payload.decode("utf-8", errors="replace")
                if self.debug:
                    print(f"[debug] RX TEXT: {text}", file=sys.stderr)
            else:
                continue
            try:
                obj = json.loads(text)
            except json.JSONDecodeError as exc:
                raise RuntimeError(
                    f"Respuesta JSON inválida ({exc}): {text[:200]!r}"
                ) from exc
            if not isinstance(obj, dict):
                raise RuntimeError(f"Respuesta JSON no es un objeto: {text[:200]!r}")
            return obj

    def call(self, seq, iface, method, value=None):
        check_call_allowed(self.read_only, iface, method)
        obj = {
            "type": "call",
            "seqId": seq,
            "iface": iface,
            "method": method,
            "payload": {"value": {} if value is None else value},
        }
        return self._request(seq, method, obj, expect_response=True)

    def get_property(self, seq, iface, prop):
        check_property_allowed(self.read_only, iface, prop)
        obj = {
            "type": "getProperty",
            "seqId": seq,
            "iface": iface,
            "property": prop,
        }
        return self._request(seq, prop, obj, expect_response=True)

    def _request(self, seq, label, obj, expect_response=True):
        self.send_json(obj)
        deadline = time.monotonic() + self.timeout
        while True:
            msg = self.recv_json(deadline)
            mtype = msg.get("type")
            if mtype != "response":
                if self.debug:
                    print(
                        f"[debug] RX ignorada type={mtype!r} seqId={msg.get('seqId')!r}",
                        file=sys.stderr,
                    )
                continue
            rseq = msg.get("seqId")
            if rseq is None:
                raise RuntimeError(f"{label}: respuesta sin seqId")
            if rseq != seq:
                if self.debug:
                    print(
                        f"[debug] RX ignorada seqId={rseq!r} (esperado {seq})",
                        file=sys.stderr,
                    )
                continue
            payload = msg.get("payload")
            if isinstance(payload, dict) and "error" in payload:
                err = payload["error"]
                if isinstance(err, dict):
                    code = err.get("code")
                    detail = err.get("msg") or err.get("message") or err
                    prefix = f"{label}: error RPC"
                    if code is not None:
                        prefix += f" ({code})"
                    raise RuntimeError(f"{prefix}: {detail}")
                raise RuntimeError(
                    f"{label}: {json.dumps(err, ensure_ascii=False)}"
                )
            if isinstance(payload, dict) and "value" in payload:
                return payload["value"]
            return payload


def handshake(sock, host, port, path, timeout, debug=False):
    reader = SocketReader(sock, timeout)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Protocol: uh-ws-proto\r\n"
        "\r\n"
    ).encode("ascii")
    sock.sendall(req)
    head = reader.read_until(b"\r\n\r\n").decode("iso-8859-1", "replace")
    if debug:
        print(f"[debug] HTTP {head!r}", file=sys.stderr)
    status = head.split("\r\n", 1)[0]
    if " 101 " not in f" {status} ":
        raise RuntimeError(f"Handshake WebSocket fallido: {status!r}")
    return reader, head


def decode_srp_value(value, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label}: la respuesta no es un objeto: {value!r}")
    return value


def parse_iperf_args(raw):
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise argparse.ArgumentTypeError(
            f"--run-iperf-args debe ser un array JSON de strings: {exc}"
        ) from exc
    if not isinstance(value, list) or not value:
        raise argparse.ArgumentTypeError(
            "--run-iperf-args debe ser un array JSON no vacío"
        )
    if any(not isinstance(item, str) or item == "" for item in value):
        raise argparse.ArgumentTypeError(
            "--run-iperf-args: cada elemento debe ser un string no vacío"
        )
    return value


def run_workflow(session, args):
    """Flujo común para WS real y para DryRunSession."""
    seq = 1

    if args.probe_setup_only:
        print("[*] Sonda de solo lectura: Unsecure.InitialSetupDone (sin contraseña ni SRP)")
        setup_done = session.get_property(seq, UNSECURE_IFACE, "InitialSetupDone")
        print(f"[+] InitialSetupDone = {setup_done!r}")
        print("[+] Sonda terminada; no se envía nada más.")
        return 0

    if not args.skip_setup_check:
        print("[*] Consultando Unsecure.InitialSetupDone (pre-auth) ...")
        setup_done = session.get_property(seq, UNSECURE_IFACE, "InitialSetupDone")
        seq += 1
        print(f"[+] InitialSetupDone = {setup_done!r}")
        if setup_done is False:
            print("[*] Equipo sin configurar: la app no hace SRP; salgo.")
            return 0

    # Paso 1: usuario + caps -> B, s [, caps servidor]
    print(f"[*] SRP paso 1: enviando usuario {args.user!r}, caps={args.caps}")
    value1 = decode_srp_value(
        session.call(
            seq, AUTH_IFACE, "SrpServerAuth",
            {"user": args.user, "caps": args.caps},
        ),
        "SrpServerAuth/1",
    )
    seq += 1
    if "B" not in value1 or "s" not in value1:
        raise RuntimeError(f"SrpServerAuth/1 sin B/s: {value1!r}")
    server_caps = value1.get("caps", 0)
    if not isinstance(server_caps, int) or isinstance(server_caps, bool):
        raise RuntimeError(f"caps del servidor inválido: {server_caps!r}")
    print(f"[+] Recibidos B y s del servidor (caps servidor={server_caps})")

    # Paso 2: A, M -> HAMK (todavía en texto plano)
    srp = compute_srp(args.password, args.user, value1["s"], value1["B"])
    print(f"[*] SRP paso 2: enviando A ({len(bn2bin(srp['A']))} B) y M")
    value2 = decode_srp_value(
        session.call(
            seq,
            AUTH_IFACE,
            "SrpServerAuth",
            {"A": b64_int(srp["A"]), "M": b64_int(srp["M1"])},
        ),
        "SrpServerAuth/2",
    )
    seq += 1
    if "HAMK" not in value2:
        raise RuntimeError(f"SrpServerAuth/2 sin HAMK: {value2!r}")
    got_hamk = int.from_bytes(b64decode_any(value2["HAMK"]), "big")
    if got_hamk != srp["expected_hamk"]:
        raise RuntimeError(
            "HAMK inválido: el servidor no demostró conocer la contraseña "
            "(o la implementación no coincide)"
        )
    print("[+] HAMK verificado: sesión SRP autenticada")

    if server_caps not in (0, 1):
        raise RuntimeError(
            f"El servidor negoció caps={server_caps}: solo se soporta caps=0 "
            "(texto plano) y caps=1 (SecretStream XChaCha20-Poly1305)"
        )
    if server_caps == 1:
        session.enable_encryption(srp["K"])
        print(
            "[+] Canal cifrado caps=1 activado: SecretStream XChaCha20-Poly1305 "
            "(clave derivada de SHA-256(S), sin imprimirla)"
        )
    else:
        print("[*] Servidor sin cifrado (caps=0): se continúa en texto plano")

    # La app llama a SetPeerCaps inmediatamente tras HAMK; es el primer frame
    # cifrado cuando caps=1. Los errores RPC se registran y se sigue, como la app.
    if not args.skip_peer_caps:
        try:
            session.call(seq, CLUSTERNODE_IFACE, "SetPeerCaps", {
                "platform": "android",
                "device_model_hint": "CLI",
                "friendly_name": "srp9016",
                "protocol_version": 1,
            })
            seq += 1
            print("[+] ClusterNode.SetPeerCaps aceptado")
        except RuntimeError as exc:
            print(f"[!] SetPeerCaps: {exc}")
    else:
        print("[*] SetPeerCaps omitido (--skip-peer-caps)")

    if not args.skip_read:
        read_methods = (
            [args.method] if args.method
            else ["GetAdminsConnectedCount", "GetWifiClientList", "GetWifiClientCount"]
        )
        last_err = None
        for method in read_methods:
            try:
                value = session.call(seq, DEVICE_IFACE, method, {})
                seq += 1
                print(f"[+] {DEVICE_IFACE}.{method}:")
                print(json.dumps(value, indent=2, ensure_ascii=False))
                last_err = None
                break
            except TimeoutError:
                raise
            except RuntimeError as exc:
                last_err = exc
                if args.debug:
                    print(f"[debug] {method} fallo: {exc}", file=sys.stderr)
        if last_err is not None:
            raise RuntimeError(f"No funcionó ningún método de lectura: {last_err}")

    if args.root_check:
        print(f"[*] Prueba de root: {DEVICE_IFACE}.RunIperf --version")
        value = session.call(
            seq,
            DEVICE_IFACE,
            "RunIperf",
            {"timeout": 10, "args": ["--version"]},
        )
        seq += 1
        print("[+] RunIperf aceptado:")
        print(json.dumps(value, indent=2, ensure_ascii=False))
        print(
            "[+] Si esto no da error, ajconfd aceptó ejecutar /usr/bin/iperf3 "
            "como root vía ubus file exec."
        )

    if args.run_iperf_args is not None:
        payload = {"timeout": args.iperf_timeout, "args": args.run_iperf_args}
        print(
            f"[*] {DEVICE_IFACE}.RunIperf timeout={args.iperf_timeout} "
            f"args={json.dumps(args.run_iperf_args, ensure_ascii=False)}"
        )
        value = session.call(seq, DEVICE_IFACE, "RunIperf", payload)
        seq += 1
        print("[+] RunIperf aceptado:")
        print(json.dumps(value, indent=2, ensure_ascii=False))

    if args.trigger_support_info:
        print(f"[*] Disparo: {DEVICE_IFACE}.GenerateSupportInfo pause_wifi_proto=0")
        value = session.call(
            seq, DEVICE_IFACE, "GenerateSupportInfo", {"pause_wifi_proto": 0}
        )
        seq += 1
        print("[+] GenerateSupportInfo aceptado:")
        print(json.dumps(value, indent=2, ensure_ascii=False))

    print("[+] OK")
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="Cliente SRP + WSS :9016 con caps=0/1 y --read-only"
    )
    parser.add_argument("password", nargs="?", default=None,
                        help="contraseña de admin (mejor omitirla: env SRP9016_PASSWORD, stdin o getpass)")
    parser.add_argument("--host", default=os.environ.get("ROUTER_IP"),
                        help="router LAN IP (or env ROUTER_IP)")
    parser.add_argument("--port", type=int, default=9016)
    parser.add_argument("--user", default=DEFAULT_USER)
    parser.add_argument("--caps", type=int, choices=(0, 1), default=DEFAULT_CAPS,
                        help="caps SRP solicitados (app=1, defecto)")
    parser.add_argument("--path", default="/")
    parser.add_argument("--skip-setup-check", action="store_true",
                        help="no consultar Unsecure.InitialSetupDone antes del SRP")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--root-check", action="store_true",
                        help="ejecuta Device.RunIperf --version como prueba de root")
    parser.add_argument("--run-iperf-args", type=parse_iperf_args, default=None,
                        metavar="JSON",
                        help='array JSON de args para Device.RunIperf, p. ej. '
                             '\'["-s","-p","5201","-1","-F","/etc/hotplug.d/dhcp/99x"]\'')
    parser.add_argument("--iperf-timeout", type=int, default=60,
                        help="timeout (0..180 s) para --run-iperf-args (defecto 60)")
    parser.add_argument("--trigger-support-info", action="store_true",
                        help="dispara Device.GenerateSupportInfo con "
                             '{"pause_wifi_proto":0} (ejecuta /usr/bin/support-info como root)')
    parser.add_argument("--method", default=None,
                        help="método de lectura alternativo en Device")
    parser.add_argument("--skip-read", action="store_true",
                        help="no ejecutar la lectura Device.Get* (p. ej. solo login+RunIperf)")
    parser.add_argument("--probe-setup-only", action="store_true",
                        help="solo consulta Unsecure.InitialSetupDone y cierra; sin contraseña ni SRP")
    parser.add_argument("--skip-peer-caps", action="store_true",
                        help="no enviar ClusterNode.SetPeerCaps tras el login")
    parser.add_argument("--read-only", action="store_true",
                        help="solo permite login, SetPeerCaps y lecturas Device.Get* en lista blanca")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()
    if not args.host:
        parser.error("falta --host o la variable de entorno ROUTER_IP")

    if args.read_only:
        if args.root_check or args.run_iperf_args is not None or args.trigger_support_info:
            parser.error(
                "--read-only no permite --root-check, --run-iperf-args "
                "ni --trigger-support-info"
            )
        if args.method and args.method not in READ_ONLY_DEVICE_METHODS:
            parser.error(
                "--read-only solo permite --method con uno de: "
                + ", ".join(sorted(READ_ONLY_DEVICE_METHODS))
            )
    if args.run_iperf_args is not None:
        if not (0 <= args.iperf_timeout <= 180):
            parser.error("--iperf-timeout debe estar entre 0 y 180")
        if len(args.run_iperf_args) > 64:
            parser.error("--run-iperf-args: demasiados argumentos")

    if not args.probe_setup_only and args.password is None:
        env_pw = os.environ.get("SRP9016_PASSWORD")
        if env_pw is not None:
            args.password = env_pw
        elif not sys.stdin.isatty():
            line = sys.stdin.readline()
            if line:
                args.password = line.rstrip("\r\n")
        if args.password is None:
            import getpass
            args.password = getpass.getpass("Contraseña admin: ")

    try:
        sock = None
        try:
            print(f"[*] TLS a {args.host}:{args.port}{args.path} ...")
            ctx = ssl._create_unverified_context()
            ctx.check_hostname = False
            raw = socket.create_connection((args.host, args.port), timeout=args.timeout)
            sock = ctx.wrap_socket(raw, server_hostname=args.host)
            sock.settimeout(args.timeout)
            reader, head = handshake(
                sock, args.host, args.port, args.path, args.timeout, args.debug
            )
            proto = next(
                (line.split(":", 1)[1].strip() for line in head.split("\r\n")
                 if line.lower().startswith("sec-websocket-protocol:")),
                None,
            )
            print(f"[+] WebSocket 101 (subprotocolo: {proto or 'no indicado'})")
            ws = WS(reader, args.timeout, args.debug, read_only=args.read_only)
            return run_workflow(ws, args)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    except Exception as exc:  # noqa: BLE001 - se informa el fallo exacto
        print(f"[-] ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
