# v2ray-agent TLS 域名匹配修复版

基于 [mack-a/v2ray-agent](https://github.com/mack-a/v2ray-agent) 的安装脚本，保留原项目作者归属及 AGPL-3.0 许可证。本目录为修改版本，不是上游官方发行版。

## 修复内容

- 同级域名的旧证书不再被误判成通配符证书；检查 DNS SAN 和证书私钥是否匹配。
- 使用 ACME 记录的实际主名称安装证书，不从域名后缀猜测 `*.example.com`。
- 新安装明确使用本次输入的域名，续期检查不会覆盖调用方的证书选择状态。
- 证书安装失败、域名不匹配、密钥不匹配或已过期时，不继续后续配置。
- 重新安装只处理当前目标域名的证书；脚本自更新指向本目录，避免覆盖本修复。

## 使用

在目标 Linux 服务器执行：

```bash
curl -fL --proto '=https' https://raw.githubusercontent.com/zipcheung/fantastic-octo-memory/master/v2ray-agent/install.sh -o /root/install.sh && bash -n /root/install.sh && chmod 700 /root/install.sh && /root/install.sh
```

先阅读脚本并备份现有配置。DNS 应指向目标服务器；选择 HTTP 验证时，CA 需要访问服务器的 80 端口。本补丁不会自动改变 DNS 或创建节点。

## 测试

```bash
bash tests/test-cert-selection.sh install.sh
```

使用临时自签名 ECC 证书，提取函数单独测试，不执行安装脚本顶层、不操作业务服务。Linux 验证：13 个场景、51 项断言、零跳过。Windows 会明确跳过无法创建字面 `*` 文件名的场景。

## 来源

修改日期：2026-12-08。基线 install.sh SHA-256：`e9778bb3bde9fb02c836d1111f9a0925fe37781813f86d24bab1726f244927ca`。`tls-domain-fix.patch` 提供与该基线的差异。具体部署配置、凭据和服务器备份不包含在本仓库。
