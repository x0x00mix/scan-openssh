#!/usr/bin/env python3
import socket
import re
import time

COMMON_PORTS = [22, 2222, 2200, 2022, 8022, 9922]
TIMEOUT = 10.0  # timeout extendido
RETRIES = 3     # intentos de lectura del banner

def ask_target():
    user = input("Ingresa dominio/IP (con puerto opcional, ej: ejemplo.com:2222): ").strip()
    if ":" in user:
        host, port = user.rsplit(":", 1)
        try:
            port = int(port)
        except:
            port = 22
        return host, port, True
    return user, None, False

def check_port(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect((host, port))
        s.close()
        return True
    except:
        return False

def find_open_ssh_port(host):
    print("\n[+] Buscando puerto SSH abierto...")
    for p in COMMON_PORTS:
        print(f"  - Probando puerto {p}...", end="")
        if check_port(host, p):
            print(" posible SSH")
            return p
        else:
            print(" cerrado")
    return None

def read_banner(host, port):
    for i in range(RETRIES):
        try:
            print(f"[+] Intentando obtener banner (intento {i+1}/{RETRIES})...")
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(TIMEOUT)
            s.connect((host, port))

            banner = ""
            # leer poco a poco hasta recibir \n
            for _ in range(5):
                try:
                    chunk = s.recv(64).decode(errors="ignore")
                    if chunk:
                        banner += chunk
                        if "\n" in banner:
                            break
                except socket.timeout:
                    pass
                time.sleep(0.5)

            s.close()

            if banner.strip():
                return banner.strip()

        except Exception as e:
            if i == RETRIES - 1:
                raise e

    raise TimeoutError("Timeout al intentar leer el banner SSH")

def parse_version(banner):
    m = re.search(r"OpenSSH[_-]?(\d+)\.(\d+)(?:p?(\d+))?", banner)
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2))
    patch = int(m.group(3) or 0)
    return (major, minor, patch)

def is_vulnerable(v):
    if v is None:
        return None
    lower = (8,5,1)
    upper = (9,8,1)
    if v < lower:
        if v < (4,4,1):
            return "old_possible"
        return False
    if lower <= v < upper:
        return True
    return False

def pretty(v):
    if v is None: return "Desconocida"
    return f"{v[0]}.{v[1]}p{v[2]}"

def main():
    host, port, explicit = ask_target()

    if not explicit:
        port = find_open_ssh_port(host)
        if port is None:
            print("\n[-] No se encontró ningún puerto SSH abierto en los puertos comunes.")
            return

    print(f"\n[+] Usando {host}:{port}")

    try:
        banner = read_banner(host, port)
        print(f"[+] Banner SSH recibido: {banner}")
    except Exception as e:
        print(f"[-] No se pudo leer el banner: {e}")
        print("\nPOSIBLES CAUSAS:")
        print(" - El puerto no es SSH.")
        print(" - Firewall bloquea el banner.")
        print(" - Banner retrasado o modificado.")
        print(" - Conexión lenta.")
        return

    version = parse_version(banner)
    print(f"[+] Versión detectada: {pretty(version)}")

    vuln = is_vulnerable(version)
    if vuln is True:
        print("\n!!! ALERTA: La versión se encuentra en el rango vulnerable del CVE-2024-6387.")
    elif vuln == "old_possible":
        print("\n[!] Versión muy antigua; revisar parches.")
    elif vuln is False:
        print("\n[+] Versión fuera del rango vulnerable.")
    else:
        print("\n[?] No se pudo determinar vulnerabilidad solo por el banner.")

    print("\nRecomendación:")
    print(" - Ejecuta 'ssh -V' directamente en el servidor si tienes acceso.")
    print(" - Las distros pueden backportear parches sin cambiar número de versión.")
    print(" - Considera activar logs SSH para ver por qué no envía banner rápido.")

if __name__ == "__main__":
    main()
