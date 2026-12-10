# irkit

**English:** [README.md](README.md) · **页面：** <https://c4bbage.github.io/irkit/>

<p align="center"><img src="docs/assets/irkit-hero.webp" alt="大量散落的文件逐渐收拢成一行，经过一个终端窗口，变成一份短清单。" width="480"></p>

irkit 是一个命令行工具，用来排查 Linux 服务器上的安全事件。它从服务器读取信息，把读到的全部内容保存在你自己的机器上，然后给你一份简短的摘要。摘要的每一条都写明出自哪个保存的文件、哪几行，想核对时随时能打开原文。

它只有一个程序文件，不需要安装别的东西。人可以在终端里直接用，AI 助手也可以把它当工具调用。

**状态：** 版本 0.2.0，已在 Debian 12、Alpine、Rocky 9 三种容器里测试。哪些内容在哪里测过，记录在 [`docs/releases/0.2.md`](docs/releases/0.2.md)。

## 工作方式

```mermaid
flowchart LR
    A[你或 AI 助手] -->|一条命令| B[你机器上的 irkit]
    B -->|ssh、插件，或手工拷贝的文件| C[Linux 服务器]
    C -->|只读检查| B
    B --> D[案件文件夹：读到的全部内容和校验值]
    B --> E[简短摘要，每条指向案件文件夹里的原文]
    E --> A
```

1. **你执行一条命令**，例如 `irkit host triage <服务器> --via ssh`。
2. **irkit 把一组只读检查发到服务器上执行。** 这些检查是内置在程序里的 shell 脚本。每个脚本在进入程序之前，都由一道自动检查确认里面的每条命令只做读取。
3. **服务器返回的全部内容被保存下来**，放在你机器上的案件文件夹里，同时保存执行的脚本、时间和 SHA-256 校验值。
4. **irkit 读取保存的内容，写出摘要**，列出值得注意的事项，每项带一个级别（high、medium、info）。
5. **你按摘要里的指引查看原文**，例如用 `irkit show` 打开 `e:<运行号>/raw.out` 的第 120 到 140 行。

### 组成部分

| 部分 | 负责什么 |
|---|---|
| 命令 | 读取你输入的内容，执行对应步骤，给出退出码 |
| 连接 | 连到服务器：本机、ssh、你自己提供的插件程序，或手工带回的文件 |
| 检查 | 内置的只读脚本，按主题分组 |
| 案件文件夹 | 保存每一次运行：原始输出、脚本、时间、校验值，以及可查询的索引 |
| 摘要规则 | 把原始输出变成带级别和出处的事项 |
| 输出 | 把摘要控制在长度上限以内，标出来自服务器的文字，遮住密码和令牌 |
| 日志和文件分析 | 处理你手头已有的文件，不需要连服务器 |

## 能做什么

### 查看一台服务器

| 命令 | 你能知道什么 |
|---|---|
| `irkit host triage` | 第一轮查看：正在运行的程序、开放的端口、当前的网络连接、近期登录、定时任务、开机自动启动的程序、登录密钥、近期改动的文件、日志能追溯到多久以前，以及内存和连接数的几个数值 |
| `--probe process --arg pid=N` | 某一个运行中程序的详情：命令行、程序文件及校验值、打开的文件、网络连接、加载的库、上级程序 |
| `--probe persistence` | 所有会自动启动的东西：定时任务、服务、启动脚本、登录脚本、登录密钥、带特殊权限的程序，以及内核模块和它们的签名者 |
| `--probe web` | 网站服务：配置文件在哪、提供哪些站点、日志在哪和每份有多大、近期改动过的脚本文件 |
| `--probe container` | 容器：有哪些、哪些带额外权限、相对原始镜像改动了什么 |
| `--probe integrity` | `ssh`、`ps`、`ls` 这类系统程序：它们的校验值，以及是否仍与软件包管理器安装时一致 |
| `--probe identity` | 这是哪台机器：主机名、机器编号、操作系统和内核 |

`triage` 还会用两种互相独立的办法分别列出运行中的程序、内核模块和开放端口，并报告两者之间的差异。

### 分析手头已有的日志和文件

| 命令 | 你能知道什么 |
|---|---|
| `irkit analyze accesslog` | 网站访问日志：符合已知攻击特征的请求、对敏感文件的请求、访问最多的来源、每小时的访问量、原先能访问后来消失的页面。可以直接读 `.gz` 文件 |
| `irkit analyze authlog` | 登录日志：反复失败的登录、成功的登录、同一地址多次失败之后的成功登录 |
| `irkit analyze webshell` | 网站目录：会执行网页请求里所带代码的脚本文件 |
| `irkit analyze binary` | 程序文件：类型、校验值、是否经过压缩来隐藏内容、里面值得注意的文字 |
| `irkit analyze textlog` | 任意文本日志：某个时间段内的行、包含指定文字的行、按字段统计的数量 |

### 保存记录

| 命令 | 作用 |
|---|---|
| `irkit case init`、`case status`、`case runs` | 建立案件，列出案件里已经采集的内容 |
| `irkit show <出处>` | 显示某条事项背后的原文 |
| `irkit pull` | 把服务器上的文件拷进案件，并记下校验值 |
| `irkit ioc add`、`ioc list` | 记录本案件里重要的地址、域名和校验值 |
| `irkit collect`、`irkit import` | 在只能手工登录的服务器上采集，再把结果带回案件 |

## 快速上手

```sh
# 从 https://github.com/c4bbage/irkit/releases 下载程序文件，或者自己构建：
git clone https://github.com/c4bbage/irkit && cd irkit
make build                              # 需要 Go，生成 dist/irkit

mkdir ~/ir-work && cd ~/ir-work
irkit case init case-001
```

能用 ssh 连上的服务器（irkit 使用你自己的 ssh 设置）：

```sh
irkit host triage ops@192.0.2.10 --via ssh --lang zh-CN
irkit host probe  ops@192.0.2.10 --via ssh --probe web
irkit pull        ops@192.0.2.10 /var/log/nginx/access.log --via ssh --analyze accesslog
```

需要手工登录的服务器：

```sh
# 在服务器上
./irkit collect                         # 写出一个文件，并显示它的校验值

# 把这个文件拷回来之后，在你的机器上
irkit import <文件> --sha256 <校验值>
```

手头已有的文件：

```sh
irkit analyze accesslog ./access.log.gz
irkit analyze authlog   ./secure
irkit analyze webshell  ./webroot/
```

按摘要里的出处查看原文：

```sh
irkit show e:<运行号>/raw.out --lines 120-140
```

## 给 AI 助手使用

- 加上 `--format json`。返回的是一个 JSON 对象，结构由 `irkit schema` 给出，长度最多 `--budget` 字节（默认 8000）。
- 来自服务器的文字放在名为 `untrusted_text` 的字段里，把它当作供阅读的信息。
- 输出里出现的密码和令牌会被替换成遮盖符号。
- 多个会话共用一个工作目录时，用 `IRKIT_CASE=<案件文件夹>` 给每个会话指定各自的案件。每次返回的结果都写明保存到了哪个案件。
- 退出码说明这次运行的结果：

| 退出码 | 含义 |
|---|---|
| 0 | 完成 |
| 2 | 命令写法有误 |
| 3 | 连不上服务器 |
| 4 | 输出缺了一部分，摘要里写明缺的是哪部分 |
| 5 | irkit 出于安全原因停止了这条命令 |
| 6 | 登录被拒绝，过一段时间再试 |
| 1 | 内部错误 |

## 结果可以信到什么程度

irkit 报告的是服务器上自带的程序给出的信息。对于可能已被攻击者控制的服务器，请同时运行 `--probe integrity`，并把它保存的校验值拿到另一台机器上，和可信的副本对比。每份结果的第一条说明都会重复这一点。

## 构建和测试

```sh
make build     # 生成本机用的 dist/irkit
make accept    # 全部测试；其中的容器测试需要 Docker
```

## 文档

- [`docs/contracts/`](docs/contracts/)：irkit 承诺的每一项行为，每项一行并有编号。
- [`docs/releases/`](docs/releases/)：每个版本的范围和测试情况。
- [`docs/design.md`](docs/design.md)：内部实现。

## 许可证

Apache-2.0，见 [`LICENSE`](LICENSE)。
