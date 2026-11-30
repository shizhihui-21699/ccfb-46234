# 投稿系统上传安全改造与持久化巡检

针对的入侵手法：上传目录被放置 `.user.ini`（每目录 PHP 配置），内容为
`auto_prepend_file = ./某张图片.jpg`，图片尾部藏 PHP 代码。PHP-FPM 在该目录
**及其所有子目录**执行任何脚本前都会先包含这张图，形成长期控制。删掉图片后
几分钟才失效，是因为 PHP 按 `user_ini.cache_ttl`（默认 300 秒）缓存 `.user.ini`。

## 组成

| 文件 | 作用 |
|---|---|
| `src/UploadHandler.php` | 重写的上传处理：任何上传都不能改变解释器行为 |
| `public/upload.php` | 投稿入口接入示例 |
| `bin/patrol.php` | 巡检/隔离/恢复命令，找出并清除已落地的此类持久化 |

## 上传处理：为什么任何上传都无法再改变解释器行为

1. **存储目录在 webroot 之外**（`STORAGE_DIR`），上传文件不可被直接执行或包含，
   下载走鉴权后的 `readfile()`。
2. **落盘文件名由服务端生成**（`年/月/随机16字节.白名单后缀`），上传者对文件名
   零控制 —— 永远落不出 `.user.ini` / `.htaccess` 这种解释器会读取的名字。
3. **归一化校验**：小写化、去尾部点/空格（Windows 变体）、拒绝一切点开头的隐藏
   文件、逐段检查多重扩展名（`shell.php.jpg`）、配置文件名黑名单
   （`.user.ini`/`.htaccess`/`web.config`/`php.ini` 等，大小写不敏感）。
4. **finfo MIME 嗅探**与扩展名白名单比对，内容不符即拒。
5. **图片一律 GD 重编码**，附加在像素数据后的 PHP 代码被物理剥除（图片马失效）。
6. 落盘权限 `0640`，无可执行位。

若历史原因必须保留 webroot 内的旧上传目录，在服务器层禁用其 PHP 引擎：

```nginx
# nginx
location ^~ /uploads/ { }   # 不要把该 location 交给 php-fpm；静态直出或 403
location ~* /uploads/.*\.(php|phtml|phar)$ { deny all; }
```

```apache
# Apache：在 uploads/ 的 <Directory> 段
php_flag engine off
RemoveHandler .php .phtml
```

## 巡检命令

```bash
# 只报告，不动文件（退出码 1 = 有发现，可用于 cron 告警）
php bin/patrol.php scan --root=/var/www/journal/uploads

# 隔离清除（默认动作是隔离而非删除：移到 webroot 外的隔离区，0600，
# 逐条写 JSONL 清单含 sha256，可取证、可恢复）
php bin/patrol.php quarantine --root=/var/www/journal/uploads \
    --quarantine-dir=/var/quarantine \
    --reload-cmd="systemctl reload php-fpm"

# 误报时按清单恢复（校验 sha256 后才放回原路径）
php bin/patrol.php restore --manifest=/var/quarantine/manifest-XXXX.jsonl
```

能力要点：

- **子目录继承**：`.user.ini` 作用于所在目录及全部子目录，因此巡检递归全树，
  并对每个发现标注影响范围；同时默认**向上检查祖先目录**（`--no-ancestors` 关闭），
  因为上传目录也可能被上级目录里的配置覆盖。
- **变体识别**：文件名大小写不敏感匹配（`.USER.INI` 等），并归一化尾部点/空格；
  隐藏文件单独扫（`glob *` 漏掉点开头的文件）。
- **引用链追踪**：解析配置里的 `auto_prepend_file`/`auto_append_file`，把被引用的
  文件（即使在扫描根之外）也纳入检查，内含 PHP 代码即定为图片马。
- **图片马检测**：对所有图片扩展名分块扫描 `<?php`/`<?=`/`<script language=php`
  特征（块间重叠防跨块漏检）。
- **不误删**：只动两类文件 —— ① 上传区域内的解释器/服务器配置文件（正常稿件
  不会叫 `.user.ini`）；② 检出 PHP 代码特征的图片。稿件 PDF、LaTeX 模板、正常
  插图一律不碰；且一律隔离而非删除，误报可 `restore`。
- **解释器缓存**：清除后提示 `user_ini.cache_ttl`（默认 300 秒）内旧配置仍生效，
  必须用 `--reload-cmd` 或手工 reload PHP-FPM 让其立即失效。

建议加 cron 定期巡检（有发现时退出码非 0 触发告警）：

```cron
*/17 * * * * php /path/to/bin/patrol.php scan --root=/var/www/journal/uploads >/dev/null || echo "uploads 目录发现可疑项" | mail -s patrol ops@example.edu
```

## 应急处置顺序（本次事件）

1. `patrol.php scan` 全量报告，确认 `.user.ini`、被引用图片马及祖先目录配置；
2. `patrol.php quarantine --reload-cmd=...` 隔离并 reload PHP-FPM（不等缓存过期）；
3. 隔离区文件保留作取证（清单里有 sha256 和原始路径）；
4. 切换投稿入口到新的 `upload.php`，旧上传入口下线；
5. 排查初始入侵点（旧上传逻辑的文件名/类型校验），轮换后台账号与数据库凭据。

## 已验证

- 12 项上传用例全部通过：正常 PNG/PDF/TeX 接受；`.user.ini`、`.USER.INI`、
  `user.ini.`、`.htaccess`、`shell.php.jpg`、`evil.php`、隐藏文件、MIME 不符
  全部拒绝；图片马经重编码后 PHP 代码被剥除。
- 巡检在模拟入侵目录上正确发现：祖先 `.htaccess`、两个大小写变体 `.user.ini`、
  被引用的图片马（含扫描根之外的 `/tmp/x.png`）、图片内嵌 PHP；隔离后正常稿件
  与图片原样保留；`restore` 可按清单完整恢复。
