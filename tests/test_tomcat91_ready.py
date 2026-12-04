# -*- coding: utf-8 -*-
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "examples"))

import tomcat91_ready as t91  # noqa: E402
import make_examples as mk  # noqa: E402

SCRIPT = os.path.join(ROOT, "tomcat91_ready.py")


def server_xml(connectors, listener='<Listener className="org.apache.catalina.core.AprLifecycleListener" SSLEngine="on" />'):
    return ('<?xml version="1.0"?>\n<Server port="8005" shutdown="SHUTDOWN">\n  %s\n  <Service name="Catalina">\n%s\n'
            '    <Engine name="Catalina" defaultHost="localhost"/>\n  </Service>\n</Server>\n' % (listener, connectors))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="t91test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def p(self, *parts):
        return os.path.join(self.tmp, *parts)

    def write_xml(self, text, *parts):
        path = self.p(*parts) if parts else self.p("server.xml")
        mk.write(path, text)
        return path

    def items_of(self, targets, kind):
        return [t for t in targets if t["kind"] == kind]


class VersionTests(unittest.TestCase):
    def test_classify_versions(self):
        self.assertEqual(t91.classify_version("9.0.80"), t91.V_DIRECT)
        self.assertEqual(t91.classify_version("10.1.30"), t91.V_OK10)
        self.assertEqual(t91.classify_version("11.0.2"), t91.V_OK10)
        self.assertEqual(t91.classify_version("10.0.27"), t91.V_100)
        self.assertEqual(t91.classify_version("8.5.100"), t91.V_OLD)
        self.assertEqual(t91.classify_version("7.0.109"), t91.V_OLD)
        self.assertEqual(t91.classify_version(None), t91.V_UNKNOWN)
        self.assertEqual(t91.classify_version("abc"), t91.V_UNKNOWN)

    def test_version_from_props_prefers_number_and_falls_back_to_info(self):
        props = t91.parse_properties(b"server.info=Apache Tomcat/9.0.80\nserver.number=9.0.80.0\n")
        self.assertEqual(t91.version_from_props(props), ("9.0.80", "server.number"))
        props = t91.parse_properties("# c\nserver.info : Apache Tomcat/8.5.99\n")
        self.assertEqual(t91.version_from_props(props), ("8.5.99", "server.info"))
        self.assertEqual(t91.version_from_props({"server.info": "Hidden"}), (None, None))

    def test_native_name_parsing(self):
        self.assertEqual(t91.native_info("tcnative-1.dll"), (1, "1.x"))
        self.assertEqual(t91.native_info("libtcnative-1.so.0.2.36"), (1, "1.2.36"))
        self.assertEqual(t91.native_info("libtcnative-1.so"), (1, "1.x"))
        self.assertEqual(t91.native_info("tcnative-2.dll"), (2, "2.x"))
        self.assertEqual(t91.native_info("libtcnative-2.so.0.0.9")[0], 2)
        self.assertIsNone(t91.native_info("tcnative-1.dll.bak"))
        self.assertIsNone(t91.native_info("catalina.jar"))


class ServerXmlTests(Base):
    def test_apr_http_to_nio(self):
        path = self.write_xml(server_xml('<Connector port="8080" protocol="org.apache.coyote.http11.Http11AprProtocol"/>'))
        items = t91.analyze_server_xml(path)
        conn = [i for i in items if i["item"].startswith("Connector")][0]
        self.assertEqual(conn["verdict"], t91.V_APR)
        self.assertTrue(conn["needs_change"])
        self.assertIn("Http11AprProtocol", conn["fixes"][0]["before"])
        self.assertIn(t91.NIO_HTTP, conn["fixes"][0]["after"])

    def test_apr_ajp_to_ajp_nio(self):
        path = self.write_xml(server_xml('<Connector port="8009" protocol="org.apache.coyote.ajp.AjpAprProtocol" secret="x"/>'))
        conn = [i for i in t91.analyze_server_xml(path) if i["item"].startswith("Connector")][0]
        self.assertEqual(conn["verdict"], t91.V_APR)
        self.assertIn('protocol="org.apache.coyote.ajp.AjpNioProtocol"', conn["fixes"][0]["after"])
        self.assertIn('secret="x"', conn["fixes"][0]["after"])

    def test_apr_https_legacy_attrs_moved_to_sslhostconfig(self):
        path = self.write_xml(server_xml(
            '<Connector port="8443" protocol="org.apache.coyote.http11.Http11AprProtocol" SSLEnabled="true" '
            'SSLCertificateFile="a.crt" SSLCertificateKeyFile="a.key" SSLVerifyClient="require" SSLFoo="1"/>'))
        conn = [i for i in t91.analyze_server_xml(path) if i["item"].startswith("Connector")][0]
        self.assertEqual(len(conn["fixes"]), 2)
        a, b = conn["fixes"][0]["after"], conn["fixes"][1]["after"]
        self.assertIn(t91.JSSE_IMPL, a)
        self.assertIn(t91.OPENSSL_IMPL, b)
        self.assertIn('certificateKeyFile="a.key"', a)
        self.assertIn('certificateVerification="required"', a)
        self.assertNotIn("SSLCertificateFile", a)
        self.assertIn("SSLFoo", conn["detail"])  # 没对照上的属性要提示

    def test_http11_with_use_apr_connector_needs_change(self):
        listener = '<Listener className="org.apache.catalina.core.AprLifecycleListener" useAprConnector="true"/>'
        path = self.write_xml(server_xml('<Connector port="8080" protocol="HTTP/1.1"/>', listener))
        items = t91.analyze_server_xml(path, frozenset({1}))
        verdicts = {i["item"]: i["verdict"] for i in items}
        self.assertEqual(verdicts["Connector port=8080 protocol=HTTP/1.1"], t91.V_APR)
        lis = [i for i in items if i["item"].startswith("Listener")][0]
        self.assertEqual(lis["verdict"], t91.V_APR)
        self.assertNotIn("useAprConnector", lis["fixes"][0]["after"])

    def test_http11_with_listener_and_native_only_reminds(self):
        path = self.write_xml(server_xml('<Connector port="8080"/><Connector port="8009" protocol="AJP/1.3"/>'))
        items = t91.analyze_server_xml(path, frozenset({1}))
        conns = [i for i in items if i["item"].startswith("Connector")]
        self.assertEqual(len(conns), 2)
        for c in conns:
            self.assertEqual(c["verdict"], t91.V_DIRECT)
            self.assertIn("自动选 APR", c["detail"])
        self.assertIn("默认 HTTP/1.1", conns[0]["item"])

    def test_nio_with_pem_hint(self):
        path = self.write_xml(server_xml(
            '<Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true">'
            '<SSLHostConfig disableSessionTickets="true"><Certificate certificateFile="a.crt" certificateKeyFile="a.key"/>'
            '</SSLHostConfig></Connector>', listener=""))
        conn = [i for i in t91.analyze_server_xml(path) if i["item"].startswith("Connector")][0]
        self.assertEqual(conn["verdict"], t91.V_DIRECT)
        self.assertIn("PEM", conn["detail"])
        self.assertIn("disableSessionTickets", conn["detail"])

    def test_commented_apr_connector_ignored(self):
        path = self.write_xml(server_xml(
            '<!-- <Connector port="9" protocol="org.apache.coyote.http11.Http11AprProtocol"/> -->'
            '<Connector port="8080" protocol="org.apache.coyote.http11.Http11Nio2Protocol"/>', listener=""))
        items = t91.analyze_server_xml(path)
        self.assertTrue(all(i["verdict"] == t91.V_DIRECT for i in items))

    def test_broken_xml_falls_back_to_text_scan(self):
        path = self.write_xml('<Server><Connector protocol="org.apache.coyote.http11.Http11AprProtocol">')
        items = t91.analyze_server_xml(path)
        verdicts = [i["verdict"] for i in items]
        self.assertIn(t91.V_UNKNOWN, verdicts)
        self.assertIn(t91.V_APR, verdicts)


class InstallTests(Base):
    def test_example_like_apr_install(self):
        mk.build_tomcat_install(self.p("tc"), "9.0.80", mk.SERVER_XML_APR, ["bin/tcnative-1.dll"])
        targets, skipped, missing = t91.scan([self.tmp])
        inst = self.items_of(targets, "tomcat-install")
        self.assertEqual(len(inst), 1)
        t = inst[0]
        self.assertEqual(t["version"], "9.0.80")
        self.assertEqual(t["verdict"], t91.V_APR)
        verdicts = [i["verdict"] for i in t["items"]]
        self.assertIn(t91.V_NATIVE1, verdicts)
        self.assertEqual(verdicts.count(t91.V_APR), 2)

    def test_native1_only_install(self):
        xml = server_xml('<Connector port="8080" protocol="org.apache.coyote.http11.Http11NioProtocol"/>')
        mk.build_tomcat_install(self.p("tc"), "9.0.124", xml, ["lib/libtcnative-1.so.0.3.1"])
        t = self.items_of(t91.scan([self.tmp])[0], "tomcat-install")[0]
        self.assertEqual(t["verdict"], t91.V_NATIVE1)
        self.assertTrue(t["needs_change"])
        self.assertTrue(any("1.3.1" in i["item"] for i in t["items"]))

    def test_tomcat_85_install(self):
        mk.build_tomcat_install(self.p("tc85"), "8.5.100", server_xml('<Connector port="8080"/>', listener=""))
        t = self.items_of(t91.scan([self.tmp])[0], "tomcat-install")[0]
        self.assertEqual(t["verdict"], t91.V_OLD)

    def test_tomcat_101_unaffected_even_with_apr_text(self):
        xml = server_xml('<Connector port="8080" protocol="org.apache.coyote.http11.Http11AprProtocol"/>')
        mk.build_tomcat_install(self.p("tc101"), "10.1.33", xml)
        t = self.items_of(t91.scan([self.tmp])[0], "tomcat-install")[0]
        self.assertEqual(t["verdict"], t91.V_OK10)
        self.assertFalse(t["needs_change"])

    def test_unknown_version_without_serverinfo(self):
        mk.build_tomcat_install(self.p("tc"), "9.0.1", server_xml('<Connector port="8080"/>', listener=""),
                                with_serverinfo=False)
        t = self.items_of(t91.scan([self.tmp])[0], "tomcat-install")[0]
        self.assertIsNone(t["version"])
        self.assertEqual(t["verdict"], t91.V_UNKNOWN)

    def test_release_notes_fallback(self):
        mk.build_tomcat_install(self.p("tc"), "9.0.1", None, with_serverinfo=False)
        mk.write(self.p("tc", "RELEASE-NOTES"), "  Apache Tomcat Version 9.0.99\n")
        t = self.items_of(t91.scan([self.tmp])[0], "tomcat-install")[0]
        self.assertEqual(t["version"], "9.0.99")

    def test_standalone_server_xml_file(self):
        path = self.write_xml(server_xml('<Connector port="8009" protocol="org.apache.coyote.ajp.AjpAprProtocol"/>'),
                              "backup", "server-old.xml")
        targets, _, _ = t91.scan([path])
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["kind"], "server.xml")
        self.assertEqual(targets[0]["verdict"], t91.V_APR)


class ArchiveTests(Base):
    def test_fat_jar_version_from_filename_and_boot_version(self):
        jar = mk.build_fat_jar(self.p("app.jar"), "9.0.83", "2.7.18")
        t = t91.scan_archive(jar)
        self.assertEqual(t["kind"], "fat-jar")
        self.assertEqual(t["version"], "9.0.83")
        self.assertEqual(t["spring_boot"], "2.7.18")
        self.assertEqual(t["verdict"], t91.V_DIRECT)
        fixes = t["items"][0]["fixes"]
        joined = "\n".join(f["after"] for f in fixes)
        self.assertIn("<tomcat.version>", joined)
        self.assertIn("ext['tomcat.version']", joined)

    def test_nested_jar_serverinfo_wins(self):
        jar = mk.build_fat_jar(self.p("app.jar"), "9.0.83", "2.7.18", inner_version="9.0.85")
        t = t91.scan_archive(jar)
        self.assertEqual(t["version"], "9.0.85")
        self.assertIn("ServerInfo.properties", t["version_source"])

    def test_war_layout_and_boot_version_from_lib(self):
        war = mk.build_fat_jar(self.p("app.war"), "9.0.70", "2.6.15", war=True, manifest_boot=False)
        t = t91.scan_archive(war)
        self.assertEqual(t["kind"], "war")
        self.assertEqual(t["version"], "9.0.70")
        self.assertEqual(t["spring_boot"], "2.6.15")

    def test_spring_boot_3_unaffected(self):
        jar = mk.build_fat_jar(self.p("app3.jar"), "10.1.31", "3.3.5")
        t = t91.scan_archive(jar)
        self.assertEqual(t["verdict"], t91.V_OK10)
        self.assertEqual(t["items"][0]["fixes"], [])

    def test_spring_boot_1_old(self):
        jar = mk.build_fat_jar(self.p("app1.jar"), "8.5.31", "1.5.22")
        t = t91.scan_archive(jar)
        self.assertEqual(t["verdict"], t91.V_OLD)
        self.assertIn("1.x", t["items"][0]["detail"])

    def test_apr_reference_in_classes(self):
        jar = mk.build_fat_jar(self.p("apr.jar"), "9.0.83", "2.7.18", apr_code=True)
        t = t91.scan_archive(jar)
        self.assertEqual(t["verdict"], t91.V_APR)

    def test_plain_jar_without_tomcat_ignored(self):
        mk.write(self.p("lib.jar"), mk.zip_bytes([("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n")]))
        self.assertIsNone(t91.scan_archive(self.p("lib.jar")))
        targets, skipped, _ = t91.scan([self.p("lib.jar")])
        self.assertEqual(targets, [])
        self.assertEqual(len(skipped), 1)

    def test_bad_zip_is_skipped(self):
        mk.write(self.p("broken.war"), b"not a zip")
        targets, skipped, _ = t91.scan([self.tmp])
        self.assertEqual(targets, [])
        self.assertIn("broken.war", skipped[0]["path"])


class CliTests(Base):
    def run_cli(self, *args):
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        return subprocess.run([sys.executable, SCRIPT] + list(args), capture_output=True, env=env)

    def test_examples_end_to_end(self):
        ex = self.p("ex")
        mk.build_all(ex)
        out = self.p("out")
        r = self.run_cli(ex, "--out", out, "--json")
        self.assertEqual(r.returncode, 1, r.stderr.decode("utf-8", "replace"))
        doc = json.loads(r.stdout.decode("utf-8"))
        self.assertEqual(doc["summary"]["targets"], 3)
        self.assertEqual(doc["summary"]["needs_change_items"], 3)
        self.assertEqual(doc["summary"]["by_verdict"], {t91.V_DIRECT: 2, t91.V_APR: 1})
        with open(os.path.join(out, "report.md"), encoding="utf-8") as f:
            md = f.read()
        self.assertIn("先改 APR 再升", md)
        self.assertIn("Http11NioProtocol", md)
        self.assertIn(t91.OFFICIAL["url"], md)
        with open(os.path.join(out, "report.csv"), encoding="utf-8-sig", newline="") as f:
            rows = list(csv.reader(f))
        self.assertEqual(rows[0], t91.CSV_HEADER)
        self.assertGreater(len(rows), 5)

    def test_exit_zero_when_nothing_to_change(self):
        mk.build_tomcat_install(self.p("tc"), "9.0.124",
                                server_xml('<Connector port="8080" protocol="org.apache.coyote.http11.Http11NioProtocol"/>'))
        r = self.run_cli(self.p("tc"), "--out", self.p("out"))
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
        self.assertIn("可直接升 9.1", r.stdout.decode("utf-8"))

    def test_missing_path_exit_2(self):
        r = self.run_cli(self.p("nope"), "--out", self.p("out"))
        self.assertEqual(r.returncode, 2)

    def test_scan_does_not_modify_inputs(self):
        ex = self.p("ex")
        mk.build_all(ex)
        before = {}
        for d, _, fs in os.walk(ex):
            for f in fs:
                fp = os.path.join(d, f)
                with open(fp, "rb") as fh:
                    before[fp] = fh.read()
        self.run_cli(ex, "--out", self.p("out"))
        for fp, data in before.items():
            with open(fp, "rb") as fh:
                self.assertEqual(fh.read(), data, fp)

    def test_no_fabricated_91_version_numbers(self):
        with open(SCRIPT, encoding="utf-8") as f:
            src = f.read()
        self.assertIsNone(re.search(r"9\.1\.\d", src))
        jar = mk.build_fat_jar(self.p("app.jar"))
        md = t91.render_md([t91.scan_archive(jar)], [], t91.summarize([t91.scan_archive(jar)]), "now")
        self.assertIsNone(re.search(r"9\.1\.\d", md))


if __name__ == "__main__":
    unittest.main()
