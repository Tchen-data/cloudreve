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
