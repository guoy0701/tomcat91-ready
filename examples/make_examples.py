#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成 examples/ 下的假数据（全部是自己造的空壳，不含任何真实 Tomcat 代码）。

    python examples/make_examples.py            # 生成到 examples/ 目录
    python examples/make_examples.py <目录>      # 生成到指定目录

生成内容：
  tomcat-9.0-apr/   假 Tomcat 9.0.80：APR HTTPS + APR AJP 连接器，bin/tcnative-1.dll
  tomcat-9.0-nio/   假 Tomcat 9.0.124：NIO HTTP + NIO HTTPS（PEM 证书），bin/tcnative-2.dll
  springboot-demo-0.0.1.jar  假 Spring Boot 2.7.18 胖 jar，内嵌 tomcat-embed-core-9.0.83.jar 空壳
"""

import io
import os
import sys
import zipfile

FIXED_TIME = (2026, 12, 5, 0, 0, 0)

SERVER_XML_APR = """<?xml version="1.0" encoding="UTF-8"?>
<!-- 假数据：模拟一台还在用 APR 连接器的 Tomcat 9.0 -->
<Server port="8005" shutdown="SHUTDOWN">
  <Listener className="org.apache.catalina.startup.VersionLoggerListener" />
  <Listener className="org.apache.catalina.core.AprLifecycleListener" SSLEngine="on" />
  <Listener className="org.apache.catalina.core.JreMemoryLeakPreventionListener" />
  <Service name="Catalina">
    <Connector port="8080" protocol="HTTP/1.1" connectionTimeout="20000" redirectPort="8443" />
    <Connector port="8443" protocol="org.apache.coyote.http11.Http11AprProtocol"
               maxThreads="150" SSLEnabled="true" scheme="https" secure="true"
               SSLCertificateFile="conf/ssl/example.crt"
               SSLCertificateKeyFile="conf/ssl/example.key"
               SSLCertificateChainFile="conf/ssl/chain.pem"
               SSLProtocol="TLSv1.2+TLSv1.3" />
    <Connector port="8009" protocol="org.apache.coyote.ajp.AjpAprProtocol"
               address="127.0.0.1" secretRequired="true" secret="change-me" redirectPort="8443" />
    <!-- 注释里的连接器不算：
    <Connector port="9443" protocol="org.apache.coyote.http11.Http11AprProtocol" />
    -->
    <Engine name="Catalina" defaultHost="localhost">
      <Host name="localhost" appBase="webapps" unpackWARs="true" autoDeploy="true" />
    </Engine>
  </Service>
</Server>
"""

SERVER_XML_NIO = """<?xml version="1.0" encoding="UTF-8"?>
<!-- 假数据：模拟一台已经用 NIO 的 Tomcat 9.0 -->
<Server port="8005" shutdown="SHUTDOWN">
  <Listener className="org.apache.catalina.startup.VersionLoggerListener" />
  <Listener className="org.apache.catalina.core.AprLifecycleListener" SSLEngine="on" />
  <Service name="Catalina">
    <Connector port="8080" protocol="org.apache.coyote.http11.Http11NioProtocol"
               connectionTimeout="20000" redirectPort="8443" />
    <Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol"
               maxThreads="150" SSLEnabled="true">
      <SSLHostConfig>
        <Certificate certificateFile="conf/ssl/example.crt"
                     certificateKeyFile="conf/ssl/example.key"
                     certificateChainFile="conf/ssl/chain.pem"
                     type="RSA" />
      </SSLHostConfig>
    </Connector>
    <Engine name="Catalina" defaultHost="localhost">
      <Host name="localhost" appBase="webapps" />
    </Engine>
  </Service>
</Server>
"""


def _zi(name, stored=False):
    zi = zipfile.ZipInfo(name, FIXED_TIME)
    zi.compress_type = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
    zi.external_attr = 0o644 << 16
    return zi


def zip_bytes(entries, stored_names=()):
    """entries: [(name, bytes)] -> zip 文件字节。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries:
            zf.writestr(_zi(name, name in stored_names), data)
    return buf.getvalue()


def write(path, data):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    kw = {} if isinstance(data, bytes) else {"encoding": "utf-8", "newline": "\n"}
    with open(path, mode, **kw) as f:
        f.write(data)


def serverinfo(version, info=None):
    info = info or "Apache Tomcat/%s" % version
    return ("# fake ServerInfo for tests\nserver.info=%s\nserver.number=%s.0\nserver.built=Dec 5 2026 00:00:00 UTC\n"
            % (info, version)).encode("latin-1")


def fake_catalina_jar(version, info=None, with_serverinfo=True):
    entries = [("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n")]
    if with_serverinfo:
        entries.append(("org/apache/catalina/util/ServerInfo.properties", serverinfo(version, info)))
    return zip_bytes(entries)


def build_tomcat_install(root, version, server_xml=None, natives=(), with_serverinfo=True):
    """造一个假 Tomcat 安装目录。natives 例如 ["bin/tcnative-1.dll"]。"""
    write(os.path.join(root, "lib", "catalina.jar"), fake_catalina_jar(version, with_serverinfo=with_serverinfo))
    write(os.path.join(root, "lib", "tomcat-coyote.jar"), zip_bytes([("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n")]))
    if server_xml is not None:
        write(os.path.join(root, "conf", "server.xml"), server_xml)
    write(os.path.join(root, "bin", "startup.bat"), "@echo off\r\nrem fake\r\n")
    for n in natives:
        write(os.path.join(root, *n.split("/")), b"MZ fake native library, not a real binary\n")
    return root


def fake_embed_core(version=None, with_serverinfo=False):
    entries = [("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n")]
    if with_serverinfo and version:
        entries.append(("org/apache/catalina/util/ServerInfo.properties", serverinfo(version)))
    return zip_bytes(entries)


def build_fat_jar(path, tomcat_version="9.0.83", boot_version="2.7.18", inner_version=None,
                  apr_code=False, war=False, manifest_boot=True):
    """造一个假 Spring Boot 胖 jar（war=True 时用 WEB-INF 布局）。
    inner_version：嵌套 jar 里 ServerInfo.properties 写的版本（None 表示空壳）。"""
    libdir = "WEB-INF/lib" if war else "BOOT-INF/lib"
    classes = "WEB-INF/classes" if war else "BOOT-INF/classes"
    mf = "Manifest-Version: 1.0\r\nMain-Class: org.springframework.boot.loader.JarLauncher\r\n" \
         "Start-Class: com.example.demo.DemoApplication\r\n"
    if manifest_boot and boot_version:
        mf += "Spring-Boot-Version: %s\r\n" % boot_version
    mf += "Spring-Boot-Classes: %s/\r\nSpring-Boot-Lib: %s/\r\n\r\n" % (classes, libdir)
    cls = b"\xca\xfe\xba\xbe fake class com/example/demo/DemoApplication"
    if apr_code:
        cls += b" org/apache/coyote/http11/Http11AprProtocol"
    entries = [
        ("META-INF/MANIFEST.MF", mf.encode("ascii")),
        (classes + "/application.properties", b"server.port=8080\n"),
        (classes + "/com/example/demo/DemoApplication.class", cls),
    ]
    stored = []
    if tomcat_version:
        n = "%s/tomcat-embed-core-%s.jar" % (libdir, tomcat_version)
        entries.append((n, fake_embed_core(inner_version, with_serverinfo=inner_version is not None)))
        stored.append(n)
    if boot_version:
        n = "%s/spring-boot-%s.jar" % (libdir, boot_version)
        entries.append((n, zip_bytes([("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n")])))
        stored.append(n)
    write(path, zip_bytes(entries, stored))
    return path


def build_all(out):
    build_tomcat_install(os.path.join(out, "tomcat-9.0-apr"), "9.0.80", SERVER_XML_APR, ["bin/tcnative-1.dll"])
    build_tomcat_install(os.path.join(out, "tomcat-9.0-nio"), "9.0.124", SERVER_XML_NIO, ["bin/tcnative-2.dll"])
    build_fat_jar(os.path.join(out, "springboot-demo-0.0.1.jar"), "9.0.83", "2.7.18")
    return out


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
    build_all(target)
    print("examples generated in %s" % target)
