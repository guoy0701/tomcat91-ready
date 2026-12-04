#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tomcat91-ready: 只读扫描 Tomcat 安装目录 / server.xml / war / Spring Boot 胖 jar，
判断 Tomcat 9.0 停止支持（2027-03-31）后能不能直接换 9.1。

官方依据：https://tomcat.apache.org/tomcat-9.0.x-eos.html
9.1 相比 9.0 只有两处差别：去掉 HTTP/HTTPS/AJP 的 APR/native 连接器；
不再支持 Tomcat Native 1.3.x（2.0.x 继续支持）。

只用 Python 3 标准库；不改任何被扫描的文件。
用法：python tomcat91_ready.py <目录或文件...> [--out 目录] [--json]
退出码：0 = 没有需改项；1 = 有需改项；2 = 参数错误（路径不存在等）。
"""

import argparse
import copy
import csv
import io
import json
import os
import re
import sys
import time
import zipfile
import xml.etree.ElementTree as ET

TOOL_NAME = "tomcat91-ready"
TOOL_VERSION = "0.1.0"

OFFICIAL = {
    "url": "https://tomcat.apache.org/tomcat-9.0.x-eos.html",
    "checked": "2026-12-05",
    "tomcat90_support_end": "2027-03-31",
    "tomcat90_download_removed_after": "2027-06-30",
    "tomcat91_support_until": "2030-12-31",
    "latest_90_known": "9.0.124",
    "latest_90_as_of": "2026-12-05",
}

# ---- 结论（verdict）-------------------------------------------------------
V_OK10 = "已是 10.1+ 不受影响"
V_DIRECT = "可直接升 9.1"
V_UNKNOWN = "版本未知"
V_NATIVE1 = "Tomcat Native 1.x 要升 2.0 或去掉"
V_APR = "先改 APR 再升"
V_100 = "10.0 早已停止支持，应升 10.1+"
V_OLD = "8.5 及更早，早已停止支持"

VERDICT_ORDER = [V_OK10, V_DIRECT, V_UNKNOWN, V_NATIVE1, V_APR, V_100, V_OLD]
SEVERITY = {v: i for i, v in enumerate(VERDICT_ORDER)}
NEEDS_CHANGE = {V_NATIVE1, V_APR, V_100, V_OLD}

# ---- 常量 -------------------------------------------------------------------
SERVERINFO = "org/apache/catalina/util/ServerInfo.properties"
NIO_HTTP = "org.apache.coyote.http11.Http11NioProtocol"
NIO_AJP = "org.apache.coyote.ajp.AjpNioProtocol"
JSSE_IMPL = "org.apache.tomcat.util.net.jsse.JSSEImplementation"
OPENSSL_IMPL = "org.apache.tomcat.util.net.openssl.OpenSSLImplementation"

NATIVE_RE = re.compile(
    r"^(?:lib)?tcnative-(\d+)(?:\.(?:dll|dylib|jnilib|a|la|lib)|\.so(?:\.[0-9.]+)?)$",
    re.IGNORECASE,
)
NATIVE_SO_VER_RE = re.compile(r"^libtcnative-(\d+)\.so\.0\.(\d+)\.(\d+)$", re.IGNORECASE)
EMBED_CORE_RE = re.compile(r"^tomcat-embed-core-(\d[\w.\-]*)\.jar$", re.IGNORECASE)
NESTED_EMBED_RE = re.compile(
    r"^(BOOT-INF/lib|WEB-INF/lib|WEB-INF/lib-provided)/(tomcat-embed-core-(\d[\w.\-]*)\.jar)$",
    re.IGNORECASE,
)
NESTED_BOOT_RE = re.compile(
    r"^(?:BOOT-INF/lib|WEB-INF/lib|WEB-INF/lib-provided)/spring-boot-(\d[\w.\-]*)\.jar$",
    re.IGNORECASE,
)
APR_CODE_MARKERS = [b"AprProtocol", b"AprLifecycleListener", b"useAprConnector"]
SKIP_DIRS = {".git", ".svn", ".hg", "__pycache__", "node_modules"}

# APR 连接器老式 SSL* 属性 -> SSLHostConfig / Certificate 属性
LEGACY_SSL_MAP = {
    "SSLCertificateFile": ("Certificate", "certificateFile"),
    "SSLCertificateKeyFile": ("Certificate", "certificateKeyFile"),
    "SSLCertificateChainFile": ("Certificate", "certificateChainFile"),
    "SSLPassword": ("Certificate", "certificateKeyPassword"),
    "SSLCACertificateFile": ("SSLHostConfig", "caCertificateFile"),
    "SSLCACertificatePath": ("SSLHostConfig", "caCertificatePath"),
    "SSLCARevocationFile": ("SSLHostConfig", "certificateRevocationListFile"),
    "SSLCARevocationPath": ("SSLHostConfig", "certificateRevocationListPath"),
    "SSLCipherSuite": ("SSLHostConfig", "ciphers"),
    "SSLProtocol": ("SSLHostConfig", "protocols"),
    "SSLVerifyClient": ("SSLHostConfig", "certificateVerification"),
    "SSLVerifyDepth": ("SSLHostConfig", "certificateVerificationDepth"),
    "SSLHonorCipherOrder": ("SSLHostConfig", "honorCipherOrder"),
    "SSLDisableCompression": ("SSLHostConfig", "disableCompression"),
    "SSLDisableSessionTickets": ("SSLHostConfig", "disableSessionTickets"),
    "SSLInsecureRenegotiation": ("SSLHostConfig", "insecureRenegotiation"),
}
VERIFY_CLIENT_MAP = {"require": "required", "optional": "optional",
                     "optional_no_ca": "optionalNoCA", "none": "none"}
PEM_ATTRS = ("certificateFile", "certificateKeyFile", "certificateChainFile")
# Tomcat 文档里标为 OpenSSL 实现专用的 SSLHostConfig 属性
OPENSSL_ONLY_ATTRS = ("caCertificatePath", "certificateRevocationListPath",
                      "disableCompression", "disableSessionTickets", "insecureRenegotiation")


# ---- 小工具 -----------------------------------------------------------------
def make_item(item, verdict, detail, file=None, fixes=None):
    return {
        "item": item,
        "verdict": verdict,
        "needs_change": verdict in NEEDS_CHANGE,
        "detail": detail,
        "file": file,
        "fixes": fixes or [],
    }


def make_fix(title, after, before=None, lang="xml"):
    return {"title": title, "lang": lang, "before": before, "after": after}


def worst(verdicts, default=V_DIRECT):
    verdicts = [v for v in verdicts if v]
    if not verdicts:
        return default
    return max(verdicts, key=lambda v: SEVERITY[v])


def norm(p):
    return os.path.normcase(os.path.abspath(p))


def parse_properties(data):
    """极简 .properties 解析（够读 ServerInfo.properties）。"""
    if isinstance(data, bytes):
        data = data.decode("latin-1")
    props = {}
    for line in data.splitlines():
        s = line.strip()
        if not s or s[0] in "#!":
            continue
        m = re.match(r"([^=:\s]+)\s*[=:\s]\s*(.*)$", s)
        if m:
            props[m.group(1)] = m.group(2).strip()
    return props


def version_from_props(props):
    """返回 (版本字符串 x.y.z, 来源键)；读不出返回 (None, None)。"""
    for key in ("server.number", "server.info"):
        v = props.get(key)
        if v:
            m = re.search(r"(\d+)\.(\d+)\.(\d+)", v)
            if m:
                return "%s.%s.%s" % m.groups(), key
    return None, None


def version_tuple(v):
    if not v:
        return None
    m = re.match(r"\s*(\d+)\.(\d+)(?:\.(\d+))?", str(v))
    if not m:
        return None
    return tuple(int(x) for x in m.groups() if x is not None)


def classify_version(v):
    t = version_tuple(v)
    if not t:
        return V_UNKNOWN
    major = t[0]
    minor = t[1] if len(t) > 1 else 0
    if major >= 11 or (major == 10 and minor >= 1):
        return V_OK10
    if major == 10:
        return V_100
    if major == 9:
        return V_DIRECT
    return V_OLD


def version_note(v, source=None):
    verdict = classify_version(v)
    t = version_tuple(v)
    src = ("（来源：%s）" % source) if source else ""
    if verdict == V_UNKNOWN:
        return verdict, "没读到 Tomcat 版本%s。请看启动日志首行 Server version，或运行 bin/version.bat / version.sh。" % src
    if verdict == V_OK10:
        return verdict, "Tomcat %s%s：10.1 及以上不受 9.0 停止支持影响（各分支支持期以官网为准）。" % (v, src)
    if verdict == V_100:
        return verdict, "Tomcat %s%s：10.0.x 已于 2022-10-31 停止支持，应升 10.1 或更高。" % (v, src)
    if verdict == V_OLD:
        return verdict, ("Tomcat %s%s：8.5 已于 2024-03-31 停止支持，更早的版本停得更早。8.5→9.x 仍是 javax 命名空间、"
                         "不用改包名，但要按官方迁移指南核对配置；可直接对准 9.1（或更新的大版本）。" % (v, src))
    if t and t[:2] == (9, 0):
        return verdict, ("Tomcat %s%s：9.0.x 官方支持到 %s，%s 后撤下载；9.1.x 维护到 %s。下面没有 APR/Native 1.x 问题的话，"
                         "换 9.1 就是普通点版本升级。" % (v, src, OFFICIAL["tomcat90_support_end"],
                                                OFFICIAL["tomcat90_download_removed_after"],
                                                OFFICIAL["tomcat91_support_until"]))
    return verdict, "Tomcat %s%s：已是 9.1 及以上的 9.x，维护到 %s。" % (v, src, OFFICIAL["tomcat91_support_until"])


def read_zip_serverinfo(zf):
    try:
        data = zf.read(SERVERINFO)
    except KeyError:
        return None, None
    props = parse_properties(data)
    v, key = version_from_props(props)
    return v, key


def elem_xml(el):
    c = copy.deepcopy(el)
    c.tail = None
    if hasattr(ET, "indent"):
        ET.indent(c, space="    ")
    return ET.tostring(c, encoding="unicode").strip()


# ---- server.xml -----------------------------------------------------------
def _is_ssl(conn):
    if conn.get("SSLEnabled", "").strip().lower() == "true":
        return True
    if conn.find("SSLHostConfig") is not None:
        return True
    return any(k in LEGACY_SSL_MAP for k in conn.attrib)


def _pem_hint(conn):
    """SSLHostConfig/Certificate 用 PEM（OpenSSL 风格）属性时的提示文字。"""
    hints = []
    for shc in conn.findall("SSLHostConfig"):
        host = shc.get("hostName", "_default_")
        pem = [a for a in PEM_ATTRS if a in shc.attrib]
        for cert in shc.findall("Certificate"):
            pem += [a for a in PEM_ATTRS if a in cert.attrib]
        if pem:
            hints.append(
                "SSLHostConfig hostName=%s 用 %s（PEM / OpenSSL 风格）：改成 NIO+JSSE 后 Tomcat 也能直接读 PEM 证书和私钥，"
                "一般不必转成 keystore；老式加密 PKCS#1 私钥若读不了，可用 openssl pkcs8 -topk8 转成 PKCS#8；"
                "想继续用 OpenSSL 实现，就得用 Tomcat Native 2.0.x。" % (host, "/".join(sorted(set(pem)))))
        only = [a for a in OPENSSL_ONLY_ATTRS if a in shc.attrib]
        if shc.find("OpenSSLConf") is not None:
            only.append("<OpenSSLConf>")
        if only:
            hints.append("SSLHostConfig hostName=%s 的 %s 在 Tomcat 文档里标为 OpenSSL 专用，改 NIO+JSSE 后不再生效，"
                         "要保留就选 NIO+OpenSSL（Native 2.0.x）。" % (host, "、".join(only)))
    return hints


def _apr_to_nio(conn, ajp, ssl, impl=None):
    c = copy.deepcopy(conn)
    c.tail = None
    c.set("protocol", NIO_AJP if ajp else NIO_HTTP)
    if not ssl:
        return c, []
    legacy = [(k, v) for k, v in conn.attrib.items() if k in LEGACY_SSL_MAP]
    leftovers = [k for k in conn.attrib if k.startswith("SSL") and k not in LEGACY_SSL_MAP
                 and k not in ("SSLEnabled",)]
    for k, _ in legacy:
        del c.attrib[k]
    c.set("SSLEnabled", "true")
    if impl:
        c.set("sslImplementationName", impl)
    if legacy and c.find("SSLHostConfig") is None:
        shc = ET.SubElement(c, "SSLHostConfig")
        cert = ET.Element("Certificate")
        for k, v in legacy:
            where, name = LEGACY_SSL_MAP[k]
            if k == "SSLVerifyClient":
                v = VERIFY_CLIENT_MAP.get(v.strip().lower(), v)
            (cert if where == "Certificate" else shc).set(name, v)
        if cert.attrib:
            shc.append(cert)
    return c, leftovers


def analyze_server_xml(path, native_majors=frozenset()):
    """返回检查项列表。native_majors：同一安装里找到的 Tomcat Native 主版本集合。"""
    items = []
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError, UnicodeDecodeError) as e:
        try:
            with open(path, "rb") as f:
                text = f.read().decode("utf-8", "replace")
        except OSError:
            text = ""
        items.append(make_item("server.xml 解析失败", V_UNKNOWN,
                               "XML 解析出错（%s），只做了文本粗查，请人工核对。" % e, path))
        stripped = re.sub(r"<!--.*?-->", "", text, flags=re.S)
        for m in re.finditer(r'protocol\s*=\s*"([^"]*Apr[^"]*)"', stripped):
            items.append(make_item("protocol=%s（文本粗查）" % m.group(1), V_APR,
                                   "发现 APR 连接器类名，9.1 已去掉，需改 NIO（见 %s / %s）。" % (NIO_HTTP, NIO_AJP), path))
        return items

    listeners = [el for el in root.iter("Listener") if "AprLifecycleListener" in el.get("className", "")]
    use_apr_conn = any(l.get("useAprConnector", "").strip().lower() == "true" for l in listeners)
    has_native = bool(native_majors)

    for l in listeners:
        if l.get("useAprConnector", "").strip().lower() == "true":
            after = copy.deepcopy(l)
            del after.attrib["useAprConnector"]
            items.append(make_item(
                "Listener AprLifecycleListener useAprConnector=true", V_APR,
                "useAprConnector=true 会让 protocol=\"HTTP/1.1\" / \"AJP/1.3\" 的连接器在找到 tcnative 时自动用 APR；"
                "9.1 没有 APR 连接器，去掉这个属性，连接器显式写 NIO 类名。", path,
                [make_fix("去掉 useAprConnector", elem_xml(after), elem_xml(l))]))
        else:
            items.append(make_item(
                "Listener AprLifecycleListener", V_DIRECT,
                "9.1 里它仍用来加载 Tomcat Native 2.0.x 给 NIO+OpenSSL 用；找不到 Native 库时只打一条 INFO 日志，可保留。", path))

    for conn in root.iter("Connector"):
        raw = conn.get("protocol")
        proto = (raw or "HTTP/1.1").strip()
        label = "Connector port=%s protocol=%s" % (conn.get("port", "?"), proto if raw is not None else "(未写，默认 HTTP/1.1)")
        ajp = "ajp" in proto.lower()
        ssl = _is_ssl(conn)
        hints = _pem_hint(conn)

        if "Apr" in proto:
            kind = "AJP" if ajp else ("HTTPS" if ssl else "HTTP")
            if ssl and not ajp:
                after_a, left = _apr_to_nio(conn, ajp, ssl, JSSE_IMPL)
                after_b, _ = _apr_to_nio(conn, ajp, ssl, OPENSSL_IMPL)
                fixes = [
                    make_fix("方案 A：NIO + JSSE，不依赖 Native", elem_xml(after_a), elem_xml(conn)),
                    make_fix("方案 B：NIO + OpenSSL，要把 Tomcat Native 升到 2.0.x 并保留 AprLifecycleListener",
                             elem_xml(after_b)),
                ]
                detail = ("APR HTTPS 连接器在 9.1 已去掉。官方建议改 NIO+JSSE 或 NIO+OpenSSL（后者要 Tomcat Native 2.0.x）。"
                          "改后片段已把连接器上的老式 SSL* 属性搬进 SSLHostConfig/Certificate；protocols/ciphers 的写法请对照文档复核。")
                if left:
                    detail += " 以下 SSL* 属性没有自动对照，需手工处理：%s。" % "、".join(left)
            else:
                after, _ = _apr_to_nio(conn, ajp, ssl)
                fixes = [make_fix("APR → NIO", elem_xml(after), elem_xml(conn))]
                detail = "APR %s 连接器在 9.1 已去掉，官方建议改 NIO：protocol 换成 %s。" % (kind, NIO_AJP if ajp else NIO_HTTP)
            if hints:
                detail += " " + " ".join(hints)
            items.append(make_item(label, V_APR, detail, path, fixes))
            continue

        if proto in ("HTTP/1.1", "AJP/1.3"):
            nio_cls = NIO_AJP if ajp else NIO_HTTP
            if use_apr_conn and listeners:
                after = copy.deepcopy(conn)
                after.tail = None
                after.set("protocol", nio_cls)
                detail = ("protocol=\"%s\" 是自动选择：AprLifecycleListener 设了 useAprConnector=true，装了 tcnative 时实际跑的是 APR。"
                          "改成显式 NIO 类名。" % proto)
                if hints:
                    detail += " " + " ".join(hints)
                items.append(make_item(label, V_APR, detail, path,
                                       [make_fix("显式写 NIO", elem_xml(after), elem_xml(conn))]))
                continue
            detail = "protocol=\"%s\" 是自动选择 NIO/APR 的写法。" % proto
            if listeners and has_native:
                detail += ("提醒：配置了 AprLifecycleListener 且找到了 tcnative 库。较新的 9.0.x 要 useAprConnector=\"true\" 才会选 APR，"
                           "较老的 9.0.x 只要能加载 tcnative 就会自动选 APR。以启动日志里的连接器名为准"
                           "（http-apr-端口 = APR，http-nio-端口 = NIO）。9.1 下这种写法会自动落到 NIO；"
                           "想稳妥可显式写 %s。" % nio_cls)
            elif listeners:
                detail += ("配置了 AprLifecycleListener，但本次扫描没找到 tcnative 库；它可能装在系统库路径"
                           "（PATH / LD_LIBRARY_PATH / java.library.path），可把那些目录也加进来扫。9.1 下会自动用 NIO。")
            else:
                detail += "没有 AprLifecycleListener，实际就是 NIO。"
            if hints:
                detail += " " + " ".join(hints)
            items.append(make_item(label, V_DIRECT, detail, path))
            continue

        detail = "非 APR 连接器（%s），9.1 照常可用。" % proto
        if hints:
            detail += " " + " ".join(hints)
        items.append(make_item(label, V_DIRECT, detail, path))
    return items


# ---- Tomcat Native ----------------------------------------------------------
def native_info(name):
    """返回 (主版本 int, 版本描述) 或 None。"""
    m = NATIVE_RE.match(name)
    if not m:
        return None
    major = int(m.group(1))
    desc = "%d.x" % major
    m2 = NATIVE_SO_VER_RE.match(name)
    if m2:
        desc = "%s.%s.%s" % m2.groups()
    return major, desc


NATIVE1_FIX = (
    "方案 1（继续用 OpenSSL 做 TLS）：换成 Tomcat Native 2.0.x 的库（Windows: tcnative-2.dll；Linux: libtcnative-2.so），\n"
    "        保留 AprLifecycleListener，HTTPS 连接器用 NIO + " + OPENSSL_IMPL + "。\n"
    "方案 2（不用 Native）：删掉 tcnative-1 库，或把它从 PATH / LD_LIBRARY_PATH / -Djava.library.path 里移走，\n"
    "        HTTPS 连接器改 NIO + JSSE。\n"
    "注意：Native 2.0.x 本身不带 APR 连接器，仍在用 APR 连接器的要先把连接器改成 NIO。"
)


def native_item(path):
    info = native_info(os.path.basename(path))
    major, desc = info
    if major == 1:
        return make_item("Tomcat Native 库 %s（%s）" % (os.path.basename(path), desc), V_NATIVE1,
                         "9.1 不再支持 Tomcat Native 1.3.x（更老的 1.x 早已不维护）。", path,
                         [make_fix("处理办法", NATIVE1_FIX, lang="text")])
    if major == 2:
        return make_item("Tomcat Native 库 %s（%s）" % (os.path.basename(path), desc), V_DIRECT,
                         "Tomcat Native 2.0.x 在 9.1 继续支持，可配合 NIO+OpenSSL 使用。", path)
    return make_item("Tomcat Native 库 %s" % os.path.basename(path), V_UNKNOWN,
                     "主版本 %d 不认识，请人工确认。" % major, path)


# ---- Spring Boot / 内嵌 Tomcat ---------------------------------------------
def spring_boot_fixes(boot_version=None):
    v = OFFICIAL["latest_90_known"]
    note = "截至 %s 已知最新 9.0.x；9.1 发布后换成官网公布的 9.1.x" % OFFICIAL["latest_90_as_of"]
    maven = ("<!-- pom.xml：继承 spring-boot-starter-parent 时，覆盖内嵌 Tomcat 版本 -->\n"
             "<properties>\n"
             "    <tomcat.version>%s</tomcat.version>  <!-- %s -->\n"
             "</properties>\n"
             "<!-- 若是 <dependencyManagement> 里 import spring-boot-dependencies 的 BOM 方式，属性覆盖不生效，\n"
             "     要在 BOM 之前单独声明 org.apache.tomcat.embed:tomcat-embed-core / -el / -websocket 的版本 -->" % (v, note))
    gradle = ("// build.gradle（Groovy，配合 io.spring.dependency-management 插件）\n"
              "ext['tomcat.version'] = '%s'  // %s\n\n"
              "// build.gradle.kts（Kotlin DSL）\n"
              "extra[\"tomcat.version\"] = \"%s\"" % (v, note, v))
    return [make_fix("Maven：覆盖 tomcat.version（以 Spring Boot 官方依赖版本属性文档为准）", maven),
            make_fix("Gradle：覆盖 tomcat.version（以 Spring Boot 官方依赖版本属性文档为准）", gradle, lang="groovy")]


def embedded_items(version, source, boot_version, apr_hits, natives, file):
    items = []
    verdict, note = version_note(version, source)
    if boot_version:
        note += " Spring Boot 版本：%s。" % boot_version
    fixes = []
    bt = version_tuple(boot_version)
    if verdict == V_DIRECT and (bt is None or bt[0] == 2):
        fixes = spring_boot_fixes(boot_version)
        note += " Spring Boot 2.x 可用 tomcat.version 属性把内嵌 Tomcat 换成更新的 9.0.x，9.1 发布后再换 9.1.x。"
    elif verdict == V_OLD and bt and bt[0] == 1:
        note += " Spring Boot 1.x 本身也早已停止维护，建议整体升级。"
    items.append(make_item("内嵌 tomcat-embed-core %s" % (version or "?"), verdict, note, file, fixes))
    if apr_hits:
        code = ("// Spring Boot 默认就是 NIO。去掉类似下面的自定义：\n"
                "//   factory.setProtocol(\"org.apache.coyote.http11.Http11AprProtocol\");\n"
                "//   factory.addContextLifecycleListeners(new AprLifecycleListener());\n"
                "// 需要显式指定时：\n"
                "factory.setProtocol(\"%s\");" % NIO_HTTP)
        items.append(make_item("代码/配置里引用了 APR", V_APR,
                               "在 %s 里发现 APR 相关字样，可能自定义成了 APR 连接器，请人工确认。" % "、".join(apr_hits[:5]),
                               file, [make_fix("改回 NIO（TomcatServletWebServerFactory 示例）", code, lang="java")]))
    for n in natives:
        items.append(native_item(n))
    return items


def scan_archive(path):
    """扫描 war / jar。返回 target 字典；没有内嵌 Tomcat 时返回 None。"""
    base = os.path.basename(path)
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        version = source = None
        kind = "war" if base.lower().endswith(".war") else "fat-jar"
        nested = None
        for n in names:
            m = NESTED_EMBED_RE.match(n)
            if m:
                nested = n
                version, source = m.group(3), "包内文件名 %s" % n
                break
        own_v, own_key = read_zip_serverinfo(zf)
        if nested:
            try:
                with zipfile.ZipFile(io.BytesIO(zf.read(nested))) as inner:
                    iv, ikey = read_zip_serverinfo(inner)
                if iv:
                    version, source = iv, "%s 内 ServerInfo.properties 的 %s" % (nested, ikey)
            except (zipfile.BadZipFile, KeyError, OSError):
                pass
        elif own_v:
            kind = "embed-jar"
            version, source = own_v, "ServerInfo.properties 的 %s" % own_key
        else:
            m = EMBED_CORE_RE.match(base)
            if m:
                kind = "embed-jar"
                version, source = m.group(1), "文件名"
            else:
                return None
        boot = None
        try:
            mf = parse_manifest(zf.read("META-INF/MANIFEST.MF"))
            boot = mf.get("Spring-Boot-Version")
        except KeyError:
            pass
        if not boot:
            for n in names:
                m = NESTED_BOOT_RE.match(n)
                if m:
                    boot = m.group(1)
                    break
        apr_hits = []
        for info in zf.infolist():
            n = info.filename
            if not (n.startswith("BOOT-INF/classes/") or n.startswith("WEB-INF/classes/")):
                continue
            if not n.lower().endswith((".class", ".properties", ".yml", ".yaml", ".xml")):
                continue
            if info.file_size > 4 * 1024 * 1024:
                continue
            data = zf.read(n)
            if any(mk in data for mk in APR_CODE_MARKERS):
                apr_hits.append(n)
        natives = [path + "!/" + n for n in names if NATIVE_RE.match(n.rsplit("/", 1)[-1])]
    items = embedded_items(version, source, boot, apr_hits, natives, path)
    t = make_target(path, kind, version, items)
    t["spring_boot"] = boot
    t["version_source"] = source
    return t


def parse_manifest(data):
    text = data.decode("utf-8", "replace").replace("\r\n", "\n")
    text = text.replace("\n ", "")  # 续行
    out = {}
    for line in text.split("\n"):
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


# ---- Tomcat 安装目录 --------------------------------------------------------
def install_version(root, catalina):
    notes = []
    version = source = None
    if catalina and os.path.isfile(catalina):
        try:
            with zipfile.ZipFile(catalina) as zf:
                v, key = read_zip_serverinfo(zf)
            if v:
                version, source = v, "lib/catalina.jar 内 ServerInfo.properties 的 %s" % key
        except (zipfile.BadZipFile, OSError) as e:
            notes.append("catalina.jar 打不开：%s" % e)
    override = os.path.join(root, "lib", *SERVERINFO.split("/"))
    if os.path.isfile(override):
        notes.append("发现 lib/%s（常见于隐藏版本号的加固做法），它会覆盖 server.info 的显示值。" % SERVERINFO)
        if not version:
            try:
                with open(override, "rb") as f:
                    v, key = version_from_props(parse_properties(f.read()))
                if v:
                    version, source = v, "lib/%s 的 %s" % (SERVERINFO, key)
            except OSError:
                pass
    if not version:
        rn = os.path.join(root, "RELEASE-NOTES")
        if os.path.isfile(rn):
            try:
                with open(rn, "r", encoding="utf-8", errors="replace") as f:
                    m = re.search(r"Apache Tomcat Version (\d+\.\d+\.\d+)", f.read())
                if m:
                    version, source = m.group(1), "RELEASE-NOTES"
            except OSError:
                pass
    return version, source, notes


def make_target(path, kind, version, items, notes=None):
    verdict = worst([i["verdict"] for i in items])
    return {
        "target": path,
        "kind": kind,
        "version": version,
        "verdict": verdict,
        "needs_change": verdict in NEEDS_CHANGE or any(i["needs_change"] for i in items),
        "items": items,
        "notes": notes or [],
    }


KIND_LABEL = {
    "tomcat-install": "Tomcat 安装目录",
    "server.xml": "单独的 server.xml",
    "fat-jar": "Spring Boot 胖 jar",
    "war": "war 包",
    "embed-jar": "tomcat-embed-core jar",
    "native": "Tomcat Native 库目录",
}


def _under(path, root):
    p, r = norm(path), norm(root)
    return p.startswith(r.rstrip("\\/") + os.sep)


def collect(paths):
    files, missing = [], []
    for p in paths:
        if os.path.isfile(p):
            files.append((os.path.normpath(p), True))
        elif os.path.isdir(p):
            for d, dirs, fs in os.walk(p):
                dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
                for f in sorted(fs):
                    files.append((os.path.normpath(os.path.join(d, f)), False))
        else:
            missing.append(p)
    seen, out = set(), []
    for f, explicit in files:
        k = norm(f)
        if k not in seen:
            seen.add(k)
            out.append((f, explicit))
    return out, missing


def scan(paths):
    files, missing = collect(paths)
    catalinas, configs, natives, archives = [], [], [], []
    for f, explicit in files:
        name = os.path.basename(f)
        low = name.lower()
        if low == "catalina.jar":
            catalinas.append(f)
        elif low == "server.xml" or (explicit and low.endswith(".xml")):
            configs.append(f)
        elif NATIVE_RE.match(name):
            natives.append(f)
        elif low.endswith((".war", ".jar")):
            archives.append((f, explicit))

    roots = {}
    for c in catalinas:
        d = os.path.dirname(c)
        root = os.path.dirname(d) if os.path.basename(d).lower() == "lib" else d
        roots.setdefault(norm(root), root)
    for c in configs:
        d = os.path.dirname(c)
        if os.path.basename(d).lower() == "conf":
            root = os.path.dirname(d) or "."
            roots.setdefault(norm(root), root)
    root_list = sorted(roots.values(), key=lambda r: -len(norm(r)))

    def owner(path):
        for r in root_list:
            if _under(path, r):
                return r
        return None

    targets, skipped = [], []
    orphan_natives = [n for n in natives if owner(n) is None]
    orphan_majors = frozenset(native_info(os.path.basename(n))[0] for n in orphan_natives)

    for root in sorted(roots.values(), key=norm):
        rk = norm(root)
        cat = next((c for c in catalinas if owner(c) is not None and norm(owner(c)) == rk), None)
        if not cat and os.path.isfile(os.path.join(root, "lib", "catalina.jar")):
            cat = os.path.join(root, "lib", "catalina.jar")
        cfgs = [c for c in configs if owner(c) is not None and norm(owner(c)) == rk]
        if not cfgs and os.path.isfile(os.path.join(root, "conf", "server.xml")):
            cfgs = [os.path.join(root, "conf", "server.xml")]
        nats = [n for n in natives if owner(n) is not None and norm(owner(n)) == rk]
        known = {norm(n) for n in nats}
        for sub in ("bin", "lib"):
            d = os.path.join(root, sub)
            if os.path.isdir(d):
                for f in sorted(os.listdir(d)):
                    fp = os.path.join(d, f)
                    if NATIVE_RE.match(f) and os.path.isfile(fp) and norm(fp) not in known:
                        nats.append(fp)
                        known.add(norm(fp))
        majors = frozenset(native_info(os.path.basename(n))[0] for n in nats)
        version, source, notes = install_version(root, cat)
        verdict, note = version_note(version, source)
        items = [make_item("Tomcat 版本 %s" % (version or "?"), verdict, note, cat)]
        for c in cfgs:
            items += analyze_server_xml(c, majors)
        if not cfgs:
            notes.append("没找到 conf/server.xml，连接器配置未检查。")
        for n in nats:
            items.append(native_item(n))
        if verdict == V_OK10:
            for it in items[1:]:
                it["detail"] = "（10.1+ 不受 9.0 停止支持影响）" + it["detail"]
                it["verdict"] = V_OK10
                it["needs_change"] = False
        t = make_target(root, "tomcat-install", version, items, notes)
        t["version_source"] = source
        targets.append(t)

    for c in configs:
        if owner(c) is not None:
            continue
        items = analyze_server_xml(c, orphan_majors)
        t = make_target(c, "server.xml", None, items,
                        ["不在 Tomcat 安装目录结构里（上级目录不是 conf），版本未知，只检查了连接器配置。"])
        targets.append(t)

    for a, explicit in archives:
        try:
            t = scan_archive(a)
        except (zipfile.BadZipFile, OSError, RuntimeError) as e:
            skipped.append({"path": a, "reason": "打不开：%s" % e})
            continue
        if t is None:
            if explicit:
                skipped.append({"path": a, "reason": "包内没找到 tomcat-embed-core（传统 war 跟随外部 Tomcat 的版本）"})
            continue
        targets.append(t)

    by_dir = {}
    for n in orphan_natives:
        by_dir.setdefault(os.path.dirname(n) or ".", []).append(n)
    for d in sorted(by_dir, key=norm):
        items = [native_item(n) for n in by_dir[d]]
        targets.append(make_target(d, "native", None, items))

    return targets, skipped, missing


def summarize(targets):
    by = {v: 0 for v in VERDICT_ORDER}
    for t in targets:
        by[t["verdict"]] += 1
    change_items = sum(1 for t in targets for i in t["items"] if i["needs_change"])
    exit_code = 1 if any(t["needs_change"] for t in targets) else 0
    return {"targets": len(targets), "by_verdict": {k: v for k, v in by.items() if v},
            "needs_change_items": change_items, "exit_code": exit_code}


# ---- 输出 -------------------------------------------------------------------
def _cell(s):
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ")


def render_md(targets, skipped, summary, generated):
    o = OFFICIAL
    L = []
    L.append("# Tomcat 9.0 → 9.1 升级体检报告")
    L.append("")
    L.append("生成时间：%s ｜ 工具：%s %s ｜ 只读扫描，未改动任何文件" % (generated, TOOL_NAME, TOOL_VERSION))
    L.append("")
    L.append("> 官方原文（%s 核对）：%s" % (o["checked"], o["url"]))
    L.append("> Tomcat 9.0.x 支持到 %s，%s 后撤下载；停止前发 9.1.x，维护到 %s。"
             "9.1 相比 9.0 只有两处差别：去掉 HTTP/HTTPS/AJP 的 APR/native 连接器；不再支持 Tomcat Native 1.3.x（2.0.x 继续支持）。"
             % (o["tomcat90_support_end"], o["tomcat90_download_removed_after"], o["tomcat91_support_until"]))
    L.append("> 截至 %s，9.1 尚未发布，9.0 已知最新为 %s。" % (o["latest_90_as_of"], o["latest_90_known"]))
    L.append("")
    L.append("## 结论汇总")
    L.append("")
    L.append("| 结论 | 目标数 |")
    L.append("|---|---|")
    for v, n in summary["by_verdict"].items():
        L.append("| %s | %d |" % (v, n))
    L.append("")
    L.append("共 %d 个目标，需改项 %d 处，退出码 %d。" % (summary["targets"], summary["needs_change_items"], summary["exit_code"]))
    L.append("")
    if not targets:
        L.append("没有找到 Tomcat 安装目录、server.xml、内嵌 Tomcat 的 war/jar 或 Tomcat Native 库。")
        L.append("")
    else:
        L.append("## 目标一览")
        L.append("")
        L.append("| # | 目标 | 类型 | Tomcat 版本 | 结论 |")
        L.append("|---|---|---|---|---|")
        for i, t in enumerate(targets, 1):
            L.append("| %d | `%s` | %s | %s | **%s** |" % (i, _cell(t["target"]), KIND_LABEL.get(t["kind"], t["kind"]),
                                                       _cell(t["version"] or "-"), t["verdict"]))
        L.append("")
        L.append("## 明细")
        L.append("")
        for i, t in enumerate(targets, 1):
            L.append("### %d. %s" % (i, t["target"]))
            L.append("")
            L.append("- 类型：%s" % KIND_LABEL.get(t["kind"], t["kind"]))
            L.append("- Tomcat 版本：%s" % (t["version"] or "未知"))
            if t.get("version_source"):
                L.append("- 版本来源：%s" % t["version_source"])
            if t.get("spring_boot"):
                L.append("- Spring Boot：%s" % t["spring_boot"])
            L.append("- **结论：%s**" % t["verdict"])
            for n in t["notes"]:
                L.append("- 备注：%s" % n)
            L.append("")
            L.append("| 检查项 | 结论 | 说明 |")
            L.append("|---|---|---|")
            for it in t["items"]:
                L.append("| %s | %s | %s |" % (_cell(it["item"]), it["verdict"], _cell(it["detail"])))
            L.append("")
            for it in t["items"]:
                if not it["fixes"]:
                    continue
                L.append("#### %s" % it["item"])
                L.append("")
                if it.get("file"):
                    L.append("文件：`%s`" % it["file"])
                    L.append("")
                for fx in it["fixes"]:
                    if fx["before"]:
                        L.append("改前：")
                        L.append("")
                        L.append("```%s" % fx["lang"])
                        L.append(fx["before"])
                        L.append("```")
                        L.append("")
                    L.append("%s：" % (("改后（%s）" % fx["title"]) if fx["before"] or fx["title"].startswith("方案") else fx["title"]))
                    L.append("")
                    L.append("```%s" % fx["lang"])
                    L.append(fx["after"])
                    L.append("```")
                    L.append("")
    if skipped:
        L.append("## 跳过的文件")
        L.append("")
        for s in skipped:
            L.append("- `%s`：%s" % (s["path"], s["reason"]))
        L.append("")
    L.append("## 说明")
    L.append("")
    L.append("- 本工具只读扫描，不修改任何文件；改前片段由 XML 解析后重新输出，注释不保留，属性顺序与原文件一致。")
    L.append("- 「可直接升 9.1」指 9.1 发布后按普通点版本升级即可；9.1 发布前请先升到最新 9.0.x。")
    L.append("- Spring Boot 的 tomcat.version 覆盖写法以 Spring Boot 官方依赖版本属性文档为准。")
    L.append("- Tomcat Native 库可能装在系统库路径（PATH / LD_LIBRARY_PATH / java.library.path），请把那些目录也加进来扫。")
    L.append("")
    return "\n".join(L)


CSV_HEADER = ["目标", "类型", "Tomcat版本", "检查项", "结论", "需改", "说明", "文件"]


def write_csv(path, targets):
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(CSV_HEADER)
        for t in targets:
            kind = KIND_LABEL.get(t["kind"], t["kind"])
            w.writerow([t["target"], kind, t["version"] or "", "（汇总）", t["verdict"],
                        "是" if t["needs_change"] else "否", "；".join(t["notes"]), ""])
            for it in t["items"]:
                w.writerow([t["target"], kind, t["version"] or "", it["item"], it["verdict"],
                            "是" if it["needs_change"] else "否", it["detail"], it["file"] or ""])


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="tomcat91_ready.py",
        description="只读扫描 Tomcat 安装目录 / server.xml / war / Spring Boot 胖 jar，判断能否直接从 Tomcat 9.0 升 9.1。")
    ap.add_argument("paths", nargs="+", help="要扫描的目录或文件")
    ap.add_argument("--out", default="tomcat91-ready-report", help="报告输出目录（默认 ./tomcat91-ready-report）")
    ap.add_argument("--json", action="store_true", help="把完整结果以 JSON 打到 stdout")
    args = ap.parse_args(argv)

    targets, skipped, missing = scan(args.paths)
    if missing:
        sys.stderr.write("路径不存在：%s\n" % "，".join(missing))
        return 2
    summary = summarize(targets)
    generated = time.strftime("%Y-%m-%d %H:%M:%S")

    os.makedirs(args.out, exist_ok=True)
    md_path = os.path.join(args.out, "report.md")
    csv_path = os.path.join(args.out, "report.csv")
    with open(md_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(render_md(targets, skipped, summary, generated))
    write_csv(csv_path, targets)

    if args.json:
        doc = {"tool": TOOL_NAME, "tool_version": TOOL_VERSION, "generated_at": generated,
               "official": OFFICIAL, "summary": summary, "targets": targets, "skipped": skipped,
               "reports": {"md": md_path, "csv": csv_path}}
        data = json.dumps(doc, ensure_ascii=False, indent=2) + "\n"
        try:
            sys.stdout.buffer.write(data.encode("utf-8"))
            sys.stdout.flush()
        except AttributeError:
            sys.stdout.write(data)
    else:
        lines = []
        for t in targets:
            lines.append("[%s] %s（%s%s）" % (t["verdict"], t["target"], KIND_LABEL.get(t["kind"], t["kind"]),
                                             (" " + t["version"]) if t["version"] else ""))
        if not targets:
            lines.append("没有找到可检查的 Tomcat 相关文件。")
        lines.append("共 %d 个目标，需改项 %d 处。报告：%s ，%s" % (summary["targets"], summary["needs_change_items"],
                                                       md_path, csv_path))
        out = "\n".join(lines) + "\n"
        try:
            sys.stdout.write(out)
        except UnicodeEncodeError:
            sys.stdout.buffer.write(out.encode(sys.stdout.encoding or "utf-8", "replace"))
    return summary["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
