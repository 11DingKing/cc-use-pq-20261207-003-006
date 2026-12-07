# Harbor Identity 设备交付身份证明
储能产品从出厂到跨区域渠道交付，需要将设备签名身份、实际验收的货批以及获准激活的客户对应起来。本服务维护这些业务承诺，客户和设备分别证明自己持有对应私钥后才能完成首次产权激活。激活之后，客户与设备共同申请限定用途的五分钟认证会话，访问详细的注册或售后登记。程序仅处理身份与登记数据，不连接或控制电力设备。

## 启动与验收

使用 Node.js 22.23.4 和 npm 10.9.9，依赖仅为内置模块，包括 SQLite 与 Ed25519。执行 `npm test` 运行实际 HTTP 及持久化业务测试，`npm run build` 检查源码语法，`npm run acceptance` 用本地合成成员、设备及货批实办交付、双签激活、认证、冻结、重启恢复及历史复验。

使用 `npm start` 启动中心。由部署者在可信环境生成独立 Ed25519 中心密钥和管理员密钥，并通过以下变量配置服务。

| 变量 | 用途 |
| --- | --- |
| HARBOR_AUTHORITY_KEY_FILE | 中心私钥 PEM 文件 |
| HARBOR_ADMIN_FILE | JSON 文件，含管理员 id 和 publicKey |
| HARBOR_AUDIT_KEY | 独立随机 32 字节 base64url 审计密钥 |
| HARBOR_DB | SQLite 文件，默认 harbor.sqlite |
| HARBOR_PORT | 本地监听端口，默认 8080 |

服务监听回环地址。跨主机使用受信 HTTPS 入口，并禁止记录包含客户邀请秘密的请求正文。运行期间配置的密钥和数据库必须访问受控并一致备份。数据库固定中心公钥、管理员公钥和审计密钥标识。安全性依赖管理方真实核实成员和实物身份、公私钥保护、可信系统时间和部署环境的完整性。系统只见到签名人声明，不能代替实际仓库验收、工厂检测或实名核实。

## 命令接口

正当办理使用 `POST /v1/challenge` 和 `POST /v1/command`。后者参数为 operation、request、payload 和 authorization。请求标识由客户端独立生成。先将 actor、operation、request、digest（payload 的 SHA-256）作为 challenge-intent 签名正文申请认证挑战；然后将 challenge 和同样的字段作为 command 签名正文。服务端核对签名、请求绑定、有效期及角色，在一个事务中办理并消费挑战。客户端验证中心签署的 command-result；正文带原 actor、operation、request、digest、result、repeated 以及 acceptedAt。

`app/client.js` 提供 `client({send,id,key,authority})`，其中 send 可以使用 `transport(url)`，key 为私钥对象，authority 是可信中心公钥。调用 run(operation,payload,request) 完成真实请求；plan 和 submit 可保留原签名来件用于安全重试。`app/parties.js` 提供设备、发运方、渠道及客户的证明签名和部分本地核验方法。使用这些接口时调用方须从可信业务输入明确期望设备、客户和用途，不从未经核验的挑战自动推断业务承诺。

成功写入由 (actor,request) 唯一识别。相同请求可找回当时的结果，另一个请求标识须经过现行身份及业务判定。查询以及准备挑战采用新标识，旧结果不代表现在有效。所有者停用后连历史重试也须拒绝，审计方可按授权查看历史。受会话保护的查询即使重试也要当场校验会话现时有效性。

| 角色 | 操作 | payload |
| --- | --- | --- |
| 管理员 | person-enroll | id、role、publicKey；渠道须指定 region |
| 管理员 | person-disable | id、reason |
| 管理员、审计 | person-list | 可选 role、after、limit |
| 工厂 | device-prepare | serial、model、market、publicKey |
| 工厂 | device-register | challenge、identity（device-prepare 的参数）、proof |
| 出厂检验 | device-approve | serial、inspection |
| 工厂 | batch-create | id、market、channel、serials |
| 工厂 | batch-dispatch | id、proof |
| 渠道 | batch-receive | id、serials、proof |
| 渠道 | invitation-create | serial、owner、secretDigest、validFor |
| 渠道 | invitation-cancel | id |
| 客户 | activation-prepare | invitation、secret |
| 客户 | activation-complete | invitation、secret、challenge、customerProof、deviceProof |
| 客户 | service-open | serial、reason |
| 售后 | service-resolve | id、disposition（clear 或 retire）、note |
| 客户 | session-prepare | serial、scope（registration 或 service-status） |
| 客户 | session-establish | serial、scope、challenge、ownerProof、deviceProof |
| 客户 | session-read | certificate、request、scope |

具有相应归属或管理资格的人可用 device-get、batch-get、invitation-get、service-get、session-get 查询单件状态，参数分别为 serial 或 id。对应的 -list 操作支持 limit 和 after 分页。设备可按 state 筛选，货批可按 status 筛选，邀请、售后、会话可按 serial 筛选；售后另可按 state 筛选。客户普通设备查询仅含摘要，详细的注册检验记录需使用 registration 会话，售后处置详情需 service-status 会话。工厂和渠道设备查询不返回客户归属。

审计角色使用 audit-activation（serial）导出注册、出货、验收及签名认领的材料，audit-subject（serial）查询设备及货批事件，audit-list（可选 after、limit）分页，audit-integrity 复核外键、业务关联、历史签名及内部审计链，audit-checkpoint 签出审计链位置。最后两者接收空对象。独立核验可用 `verifyActivation(archive, authority, trust)`，trust 提供独立可信的 factoryKey、channelKey、ownerKey，而非仅信任归档自带的公钥。历史核验只确认当时材料的关系。审计检查点需要另行保存，内部 MAC 链本身无法证明数据库没有丢失整个尾部。

## 证据及状态约定

公钥是 Ed25519 SPKI DER 的 base64url，签名是无填充 base64url。签名字节为 UTF-8 下的 `harbor/v1/<用途>`、换行和规范 JSON；对象按键排序、数组顺序不变、仅允许安全整数。签名分别绑定 command、registration、dispatch、receive、owner-activation、device-activation、owner-session、device-session 等用途。签发的证书和领域回执也有独立用途。所有期限采用 Unix 毫秒左闭右开，邀请有效时长为 60 秒至 24 小时。邀请秘密由渠道产生并安全传给指定客户，仅以摘要登记；邀请和设备/客户联合持有证明均是认领必要条件。

设备经过 pending、qualified、in_transit、received、active 的生命周期。货批封存后不改清单，必须由其指定区域渠道完整验收，渠道才能创建该设备的首次认领邀请。一台设备只能拥有一份已确认的激活证书，处置尚未确认邀请不转移已经确认的产权。售后冻结推进设备认证代数，清除冻结或退役再次推进；旧会话、冻结前挂起的认证挑战均不可恢复成当前权限。现行会话还需验证客户身份、归属、用途、期限。渠道在独立认领完成之后退出，不连带撤回客户的已确认产权或正常会话。

历史单据永久保持原身份与签名。程序数据库不保存成员或设备私钥，也不会在运行时访问外部服务。
