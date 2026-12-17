# Cloudreve 社区版 OIDC 登录

此扩展为一个已有的活跃 Cloudreve 账号添加独立登录入口。使用本地密码、WebAuthn 和 WebDAV 时沿用原有流程。已有的账号二步验证仍然生效。

## 服务端配置

在服务进程的环境中配置以下六项。缺项或 URL 不合法时 OIDC 登录关闭。密钥仅通过服务器私有配置注入。

| 环境变量 | 配置值 |
| --- | --- |
| `CR_OIDC_ISSUER` | OIDC 发行者的 HTTPS URL，必须与 discovery 的 issuer 完全一致 |
| `CR_OIDC_CLIENT_ID` | 在统一登录服务注册的客户端 ID |
| `CR_OIDC_CLIENT_SECRET` | 该客户端的独立密钥 |
| `CR_OIDC_REDIRECT_URI` | 完整公开回调，例如 `https://drive.example.org/api/v4/session/oidc/callback` |
| `CR_OIDC_ALLOWED_SUBJECT` | 发行者为该用户签发的固定 sub |
| `CR_OIDC_ALLOWED_EMAIL` | 已验证且与现有 Cloudreve 账号一致的邮箱 |

身份服务须支持授权码、S256 PKCE、RS256、UserInfo，授权、令牌、UserInfo、JWKS 端点须与 issuer 同源。用中间身份服务接入 Google 时，须由该服务限定 Google 登录方式并校验 Google 的身份，Cloudreve 填该服务签发的 sub。反向代理保留原始 Host 和 Origin，访问日志应排除回调参数。

## 接口和验收

1. 读取 `GET /api/v4/session/oidc/status` 的 `data.enabled`，启用时才能显示登录入口。
2. 浏览器整页跳转到 `GET /api/v4/session/oidc/start`，在五分钟内完成授权。回调仅签发一次性 HttpOnly Cookie，成功返回 `/session?oidc=finish`，失败返回 `/session?oidc=error`。
3. 同源浏览器在 60 秒内空 POST 到 `/api/v4/session/oidc/finish`。成功结果与密码登录相同。收到 `CodeNotFullySuccess` 时，把 data 作为 session_id 继续调用原有二步验证接口。
4. 针对错误身份、OAuth 失败、停用用户、票据重放及二步验证运行 `CGO_ENABLED=0 go test ./routers/controllers -run TestOIDCLogin`。构建前按照上游流程准备 `application/statics/assets.zip`，使用配套前端，确保发起路径和回调路径在同一站点。

## 从源码构建

此分支基于上游社区版 4.20.0。先安装 Go 1.26.5、Node.js 24、Yarn Classic 1.22.22、curl、sha256sum、patch、zip 和 Git。在本分支根目录执行以下命令。

```sh
git submodule update --init -- assets
.build/build-google-assets.sh 4.20.0
export CGO_ENABLED=0
go test -count=1 ./service/user ./routers/controllers ./routers ./pkg/auth ./middleware
go test -count=1 pkg/cache/driver.go pkg/cache/memo.go pkg/cache/redis.go pkg/cache/take_test.go
go build -trimpath -ldflags "-s -w -X github.com/cloudreve/Cloudreve/v4/application/constants.BackendVersion=4.20.0 -X github.com/cloudreve/Cloudreve/v4/application/constants.LastCommit=$(git rev-parse --short HEAD)" -o ./cloudreve .
```

构建脚本只修改临时副本，校验子模块提交和 Google 官方图标的 SHA-256，然后打包浏览器资源。可设置 `GOOGLE_LOGO_FILE` 使用已下载的原始图标。更新子模块时需要重新检查补丁和构建脚本的版本锁。保留原项目的开源许可证和声明。

运行时请备份配置和数据库。采用原有容器时，可从相同版本的社区镜像构建，将新二进制复制到 `/cloudreve/cloudreve` 并保持可执行。使用容器编排的私有环境文件注入上面的六个变量。应避免把密钥放进镜像、浏览器资源或日志。

## 会话和权限

- 只有预先存在的活跃账号可用此入口。新用户注册由原有开关控制，单人部署请关闭开放注册。
- 通过统一登录成功后，网盘按本地设置签发会话。退出统一登录不会自动撤销已经存在的网盘会话。更换设备时也请退出网盘，必要时在账号安全设置中撤销会话。
- OIDC 配置不完整时隐藏入口。身份服务不可用时，仍可使用已启用的密码、通行密钥和 WebDAV 方式。
- 反向代理应保持 HTTPS 的原始 Host 和 Origin，禁止缓存登录与回调，避免在任何层记录回调参数。新授权必须由当前浏览器发起，失败时不会清空已有的登录状态。
