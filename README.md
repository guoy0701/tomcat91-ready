# tomcat91-ready

**结论先说：** Tomcat 9.0 在 2027-03-31 停止支持，官方会发 9.1 接班（维护到 2030-12-31）。9.1 只比 9.0 少了 APR/native 连接器和对 Tomcat Native 1.3.x 的支持，所以没用 Native、或已用 Native 2.0.x 的部署，换 9.1 就是一次普通点版本升级，不用迁 jakarta。本工具只读扫描 Tomcat 安装目录、server.xml、war 和 Spring Boot 胖 jar，告诉你每一处属于「可直接升 9.1」还是「先改 APR 再升」/「Tomcat Native 1.x 要升 2.0 或去掉」，并给出 server.xml 改前改后片段；它不改任何文件，也管不到 PATH 里没扫到的 Native 库和代码里动态拼出来的配置。

> English: **tomcat91-ready** is a read-only, stdlib-only Python 3 scanner that tells you whether a Tomcat 9.0 deployment can move to Tomcat 9.1 as a plain point-release upgrade. Per the official notice, 9.1 differs from 9.0 only in dropping the APR/native HTTP/HTTPS/AJP connectors and Tomcat Native 1.3.x support. The tool inspects Tomcat install dirs (`lib/catalina.jar`), `conf/server.xml` connectors and listeners, `tomcat-embed-core` inside WARs / Spring Boot fat JARs, and `tcnative` libraries, then writes `report.md`, `report.csv` and optional JSON with before/after `server.xml` snippets (APR → `Http11NioProtocol` / `AjpNioProtocol`). Exit code 1 means something must change first.

## 遇到这些报错，多半就是这件事

| 你看到的 | 原因 | 先跑 |
|---|---|---|
| 换了新 Tomcat 后启动日志里有 `java.lang.ClassNotFoundException: org.apache.coyote.http11.Http11AprProtocol`（或 `AjpAprProtocol`），连接器起不来 | server.xml 还在用 APR 连接器；9.1 和 10.1+ 都去掉了 APR 连接器 | `python tomcat91_ready.py 安装目录`，报告给出改成 NIO 的 server.xml 片段 |
| 直接跳到 Tomcat 10.1，应用部署后报 `java.lang.ClassNotFoundException: javax.servlet.http.HttpServlet` 或 `java.lang.NoClassDefFoundError: javax/servlet/Filter` | 10.x 起 Servlet API 包名从 `javax.*` 换成 `jakarta.*`；只是为了躲开 9.0 停支持的话，换 9.1 不用迁包名 | 结论“可直接升 9.1”的部署优先走 9.1 |
| 安全扫描、等保测评提示“Apache Tomcat 9.0 即将/已经停止支持” | 9.0.x 支持到 2027-03-31，2027-06-30 后撤下载 | 同上，先看哪些部署能直接升 |

## 官方依据

- 原文：<https://tomcat.apache.org/tomcat-9.0.x-eos.html>（2026-12-05 核对）
- Tomcat 9.0.x 支持到 **2027-03-31**；**2027-06-30** 后撤下 9.0 下载链接。
- 停止前发 9.1.x，维护到 **2030-12-31**。
- 9.1 与 9.0 的差别只有两条：
  1. 去掉 HTTP、HTTPS、AJP 的 APR/native 连接器；
  2. 不再支持 Tomcat Native 1.3.x（2.0.x 继续支持）。
- 不用 Tomcat Native、或已用 Native 2.0.x 的，从 9.0 换 9.1 和普通点版本升级没有区别。
- 官方迁移建议：APR AJP / APR HTTP 改 NIO；APR HTTPS 改 NIO+JSSE 或 NIO+OpenSSL（后者要 Tomcat Native 2.0.x）。
- 截至 2026-12-05，9.1 还没发布，9.0 最新是 9.0.124。本工具不会编造 9.1 的具体版本号。

## 用法

只需要 Python 3.8+，不装任何第三方包。

```
python tomcat91_ready.py <目录或文件...> [--out 目录] [--json]
```

- 可以一次给多个目录或文件：Tomcat 安装目录、`server.xml`（任何文件名的 .xml 也行）、`.war`、`.jar`、存放 tcnative 库的目录。
- `--out`：报告目录，默认 `./tomcat91-ready-report`，写 `report.md`（中文）和 `report.csv`（UTF-8 带 BOM，Excel 直接打开）。
- `--json`：把完整结果以 JSON 打到 stdout（报告文件照常写）。
- 退出码：`0` 没有需改项；`1` 有需改项；`2` 路径不存在。可直接放进 CI。

```
python tomcat91_ready.py D:\apache-tomcat-9.0.80 D:\apps --out out
python tomcat91_ready.py /opt/tomcat /usr/lib64 --json > result.json
```

## 扫什么

| 对象 | 怎么判断 |
|---|---|
| Tomcat 安装目录 | `lib/catalina.jar` 里 `org/apache/catalina/util/ServerInfo.properties` 的 `server.number` / `server.info`；读不到再看 `lib/` 下的 ServerInfo 覆盖文件和 `RELEASE-NOTES` |
| `conf/server.xml` | 用 `xml.etree` 解析（注释里的连接器不算）：`Connector` 的 `protocol` 含 `Apr`（`Http11AprProtocol`、`AjpAprProtocol` 等）；`protocol="HTTP/1.1"` / `"AJP/1.3"` 或不写时，若有 `AprLifecycleListener` 且找到 tcnative，提醒可能自动选了 APR；`useAprConnector="true"` 直接算需改；`SSLHostConfig`/`Certificate` 用 `certificateKeyFile` 等 PEM（OpenSSL 风格）属性、OpenSSL 专用属性时给提示 |
| war / Spring Boot 胖 jar | `BOOT-INF/lib/`、`WEB-INF/lib/`、`WEB-INF/lib-provided/` 下的 `tomcat-embed-core-<版本>.jar`，并用 `zipfile` 打开嵌套 jar 读 ServerInfo；Spring Boot 版本取 MANIFEST 的 `Spring-Boot-Version` 或 `spring-boot-<版本>.jar`；`classes/` 里出现 `AprProtocol` / `AprLifecycleListener` 字样时提醒 |
| Tomcat Native 库 | `tcnative-1.dll`、`libtcnative-1.so*`、`tcnative-2.dll`、`libtcnative-2.so*` 等，按文件名判断主版本 |

## 结论怎么读

| 结论 | 含义 | 需改（退出码 1） |
|---|---|---|
| 可直接升 9.1 | 9.0.x 且没有 APR / Native 1.x 问题，9.1 发布后按点版本升级；之前先升到最新 9.0.x | 否 |
| 先改 APR 再升 | 用了 APR 连接器（或 `useAprConnector="true"`），按下面的片段改成 NIO | 是 |
| Tomcat Native 1.x 要升 2.0 或去掉 | 找到 tcnative-1 库 | 是 |
| 已是 10.1+ 不受影响 | 10.1 / 11 等 | 否 |
| 8.5 及更早，早已停止支持 | 8.5 于 2024-03-31 停止支持 | 是 |
| 10.0 早已停止支持，应升 10.1+ | 10.0 于 2022-10-31 停止支持（补充项） | 是 |
| 版本未知 | 读不到版本号，需人工确认 | 否 |

## 改法示例

APR HTTPS → NIO + JSSE（报告里会按你的原配置生成，另附 NIO + OpenSSL 方案）：

```xml
<!-- 改前 -->
<Connector port="8443" protocol="org.apache.coyote.http11.Http11AprProtocol" SSLEnabled="true"
           SSLCertificateFile="conf/ssl/example.crt" SSLCertificateKeyFile="conf/ssl/example.key" />
<!-- 改后 -->
<Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true"
           sslImplementationName="org.apache.tomcat.util.net.jsse.JSSEImplementation">
    <SSLHostConfig>
        <Certificate certificateFile="conf/ssl/example.crt" certificateKeyFile="conf/ssl/example.key" />
    </SSLHostConfig>
</Connector>
```

APR AJP → `protocol="org.apache.coyote.ajp.AjpNioProtocol"`；APR HTTP → `protocol="org.apache.coyote.http11.Http11NioProtocol"`。

Spring Boot 2.x（内嵌 Tomcat 9.0，例如 2.7.18 默认带 9.0.83）覆盖内嵌 Tomcat 版本：

```xml
<!-- Maven，继承 spring-boot-starter-parent 时 -->
<properties>
    <tomcat.version>9.0.124</tomcat.version>
</properties>
```

```groovy
// Gradle，配合 io.spring.dependency-management 插件
ext['tomcat.version'] = '9.0.124'
```

> 以 Spring Boot 官方依赖版本属性文档为准。9.1 发布前先填最新 9.0.x（截至 2026-12-05 为 9.0.124），9.1 发布后再换成官网公布的 9.1.x，并先在测试环境验证。用 BOM import 方式的 Maven 项目，属性覆盖不生效，要单独声明 `tomcat-embed-*` 版本。

## 输出示例

`examples/` 下是自己造的假数据（`python examples/make_examples.py` 可重新生成）：

```
> python tomcat91_ready.py examples --out out
[先改 APR 再升] examples\tomcat-9.0-apr（Tomcat 安装目录 9.0.80）
[可直接升 9.1] examples\tomcat-9.0-nio（Tomcat 安装目录 9.0.124）
[可直接升 9.1] examples\springboot-demo-0.0.1.jar（Spring Boot 胖 jar 9.0.83）
共 3 个目标，需改项 3 处。报告：out\report.md ，out\report.csv
```

- `tomcat-9.0-apr`：8443 APR HTTPS、8009 APR AJP 两处要改 NIO，`bin/tcnative-1.dll` 要升 2.0 或去掉；8080 `HTTP/1.1` 给出“可能自动选 APR”的提醒。
- `tomcat-9.0-nio`：全是 NIO，PEM 证书给出“JSSE 也能读”的提示，`tcnative-2.dll` 没问题。
- 胖 jar：内嵌 9.0.83、Spring Boot 2.7.18，给 Maven / Gradle 覆盖写法。
- 退出码 1。

## 局限

- **只读扫描，不改任何文件**；报告里的改后片段要你自己确认后再改，改前片段是解析后重新输出的，注释不保留。
- Native 库只按文件名判断主版本；装在系统库路径（`PATH`、`LD_LIBRARY_PATH`、`-Djava.library.path`）里的，请把那些目录也作为参数传进来。
- `protocol="HTTP/1.1"` 实际是否跑在 APR 上取决于版本、`useAprConnector` 和库能否加载，最终以启动日志里的连接器名（`http-apr-8080` / `http-nio-8080`）为准。
- 不解析 `${...}` 占位符、`catalina.properties` 替换、Java 代码里动态创建的连接器；胖 jar 里只做字面量查找。
- `SSLProtocol` → `protocols`、`SSLCipherSuite` → `ciphers` 是原样搬过去的，写法请对照 Tomcat 文档复核。
- 不检查应用本身的兼容性，也不判断 10.1+ 的 jakarta 迁移；官方更推荐有条件的直接升到更新的大版本（可用 Tomcat Migration Tool for Jakarta EE）。

## 测试

```
python -m unittest discover -s tests
```

## 许可

MIT，见 [LICENSE](LICENSE)。

## 作者

格里灰丝 · [myagilab.com](https://myagilab.com)：做 AI 落地和业务自动化。有问题欢迎提 Issue。
