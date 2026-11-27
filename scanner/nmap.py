import ipaddress, os, re, shutil, subprocess, xml.etree.ElementTree as ET

def valid_target(target):
    target = target.strip()
    if not target or len(target) > 128:
        return False
    if any(x in target for x in [";", "&", "|", "`", "$", ">", "<", "\n", "\r"]):
        return False
    try:
        net = ipaddress.ip_network(target, strict=False)
        return net.num_addresses <= int(os.getenv("MAX_TARGET_ADDRESSES", "256"))
    except ValueError:
        try:
            ipaddress.ip_address(target)
            return True
        except ValueError:
            return bool(re.fullmatch(r"[A-Za-z0-9.-]{1,253}", target))

def scan(target):
    if shutil.which("nmap") is None:
        raise RuntimeError("nmap is not installed")
    cmd = ["nmap", "-Pn", "-sV", "--open", "--max-retries", "1",
           "--host-timeout", "60s", "-oX", "-", target]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or "Nmap failed")
    return parse_xml(p.stdout)

def parse_xml(xml):
    root = ET.fromstring(xml)
    out = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addr = host.find("address")
        if addr is None:
            continue
        hostname = ""
        h = host.find("./hostnames/hostname")
        if h is not None:
            hostname = h.get("name","")
        os_name = ""
        om = host.find("./os/osmatch")
        if om is not None:
            os_name = om.get("name","")
        services = []
        for p in host.findall("./ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            s = p.find("service")
            services.append({
                "port": int(p.get("portid")),
                "protocol": p.get("protocol","tcp"),
                "service": s.get("name","") if s is not None else "",
                "product": s.get("product","") if s is not None else "",
                "version": s.get("version","") if s is not None else "",
            })
        out.append({"ip": addr.get("addr"), "hostname": hostname, "os": os_name, "services": services})
    return out
