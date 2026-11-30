#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * patrol.php —— .user.ini / .htaccess 持久化巡检与清除命令
 *
 * 背景：攻击者在上传目录放置 `.user.ini`（内容如
 *   auto_prepend_file = /var/www/uploads/avatar.jpg
 * ），PHP-FPM/CGI 在该目录及**所有子目录**执行任何脚本前都会先包含那张
 * 藏了 PHP 代码的图片。`.user.ini` 会被 PHP 缓存 user_ini.cache_ttl 秒
 * （默认 300），所以删文件后几分钟才真正失效 —— 清除后必须 reload PHP-FPM
 * 或等待缓存过期。
 *
 * 用法：
 *   php patrol.php scan       --root=/var/www/uploads [--root=...] [--json]
 *   php patrol.php quarantine --root=/var/www/uploads --quarantine-dir=/var/quarantine
 *                             [--reload-cmd="systemctl reload php-fpm"]
 *   php patrol.php restore    --manifest=/var/quarantine/manifest-20261201-120000.jsonl
 *
 * 默认还会从每个 root 向上检查祖先目录（子目录会继承祖先的 .user.ini）。
 * 清除策略：隔离（移动到 webroot 之外的隔离区并留清单），不直接删除 ——
 * 保留取证证据，误报可恢复。
 */

const CONFIG_BASENAMES = ['.user.ini', 'user.ini', 'php.ini', '.htaccess', '.htpasswd', 'web.config'];

// 配置文件里出现即判定为"改变解释器/服务器行为"的指令
const DANGEROUS_DIRECTIVES = [
    'auto_prepend_file', 'auto_append_file',          // .user.ini / php_value
    'include_path', 'extension', 'disable_functions',
    'php_value', 'php_flag', 'php_admin_value', 'php_admin_flag',  // .htaccess
    'sethandler', 'addhandler', 'addtype',            // 把图片当 PHP 解析
];

const IMAGE_EXTS = ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'tif', 'tiff', 'ico', 'svg'];

// 图片/附件内容里的 PHP 代码特征
const PHP_PAYLOAD_PATTERN = '/<\?(php|=|\s)|<\s*script\s+language\s*=\s*["\']?php/i';

final class Finding
{
    public function __construct(
        public string $path,
        public string $type,      // config | payload | referenced-payload
        public string $severity,  // high | medium
        public string $reason,
        public ?string $affects = null,   // config 文件影响的目录子树
    ) {}
}

final class Scanner
{
    /** @var Finding[] */
    private array $findings = [];
    /** @var string[] 已从配置文件解析出的被引用文件 */
    private array $referenced = [];

    public function __construct(private readonly bool $verbose = false) {}

    /** @return Finding[] */
    public function scanRoot(string $root, bool $checkAncestors = true): array
    {
        $root = rtrim(realpath($root) ?: $root, '/');
        if (!is_dir($root)) {
            fwrite(STDERR, "跳过（不是目录）: {$root}\n");
            return [];
        }
        if ($checkAncestors) {
            $this->scanAncestors($root);
        }
        $this->walk($root);
        return $this->findings;
    }

    /** 沿父目录向上找配置文件 —— 子目录会继承它们。 */
    private function scanAncestors(string $dir): void
    {
        $dir = dirname($dir);
        while ($dir !== '/' && $dir !== '.' && $dir !== '') {
            foreach (CONFIG_BASENAMES as $name) {
                $hit = $this->findCaseInsensitive($dir, $name);
                if ($hit !== null) {
                    $this->inspectConfig($hit, /*inherited*/ true);
                }
            }
            $dir = dirname($dir);
        }
    }

    private function walk(string $root): void
    {
        $it = new RecursiveIteratorIterator(
            new RecursiveCallbackFilterIterator(
                new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
                function (SplFileInfo $cur) {
                    // 不跟随符号链接，防止被引到 webroot 外误伤正常文件
                    return !$cur->isLink();
                }
            )
        );
        foreach ($it as $file) {
            /** @var SplFileInfo $file */
            if (!$file->isFile()) {
                continue;
            }
            $path = $file->getPathname();
            $norm = $this->normalizeName($file->getBasename());

            if (in_array($norm, CONFIG_BASENAMES, true)) {
                $this->inspectConfig($path, false);
                continue;
            }
            $ext = strtolower(pathinfo($norm, PATHINFO_EXTENSION));
            if (in_array($ext, IMAGE_EXTS, true)) {
                $this->inspectImage($path);
            }
        }
    }

    /** 归一化文件名：小写 + 去尾部点/空格（覆盖大小写与 Windows 变体）。 */
    private function normalizeName(string $name): string
    {
        return strtolower(rtrim($name, ". \t\n\r\0\x0B"));
    }

    /** 在目录内做大小写不敏感的文件名查找（应对 .USER.INI 等变体）。 */
    private function findCaseInsensitive(string $dir, string $name): ?string
    {
        foreach (glob($dir . '/*', GLOB_NOSORT) ?: [] as $p) {
            if ($this->normalizeName(basename($p)) === $name) {
                return $p;
            }
        }
        // 隐藏文件不在 glob * 里，再扫一遍
        foreach (glob($dir . '/.*', GLOB_NOSORT) ?: [] as $p) {
            $b = basename($p);
            if ($b === '.' || $b === '..') continue;
            if ($this->normalizeName($b) === $name) {
                return $p;
            }
        }
        return null;
    }

    private function inspectConfig(string $path, bool $inherited): void
    {
        $content = (string) @file_get_contents($path);
        $lower   = strtolower($content);
        $hits    = [];
        foreach (DANGEROUS_DIRECTIVES as $d) {
            if (str_contains($lower, $d)) {
                $hits[] = $d;
            }
        }

        // 解析 prepend/append 引用的文件，纳入检查
        if (preg_match_all('/auto_(?:prepend|append)_file\s*=\s*["\']?([^\s"\'#;]+)/i', $content, $m)) {
            foreach ($m[1] as $ref) {
                $refPath = str_starts_with($ref, '/') ? $ref : dirname($path) . '/' . $ref;
                $this->referenced[] = $refPath;
                if (is_file($refPath) && $this->containsPhp($refPath)) {
                    $this->findings[] = new Finding(
                        $refPath, 'referenced-payload', 'high',
                        "被 {$path} 的 auto_prepend/append 引用，且内含 PHP 代码（图片马）",
                    );
                }
            }
        }

        $dir = dirname($path);
        if ($hits !== []) {
            $this->findings[] = new Finding(
                $path, 'config', 'high',
                '含解释器/服务器行为指令: ' . implode(', ', $hits)
                    . ($inherited ? '（祖先目录，作用于子树）' : ''),
                $dir . ' 及其全部子目录',
            );
        } else {
            // 上传目录里出现任何配置文件本身就可疑（正常稿件不会叫这个名字），
            // 但内容无害，定 medium，隔离供人工复核。
            $this->findings[] = new Finding(
                $path, 'config', 'medium',
                '上传区域内存在配置文件（内容未见危险指令，仍建议隔离复核）'
                    . ($inherited ? '（祖先目录）' : ''),
                $dir . ' 及其全部子目录',
            );
        }
    }

    private function inspectImage(string $path): void
    {
        if ($this->containsPhp($path)) {
            $this->findings[] = new Finding(
                $path, 'payload', 'high',
                '图片文件内嵌 PHP 代码（疑似图片马）',
            );
        }
    }

    /** 分块读取，避免大文件占内存；块间保留重叠防止特征跨块漏检。 */
    private function containsPhp(string $path): bool
    {
        $fh = @fopen($path, 'rb');
        if (!$fh) return false;
        $tail = '';
        while (!feof($fh)) {
            $chunk = $tail . fread($fh, 1 << 20);
            if (preg_match(PHP_PAYLOAD_PATTERN, $chunk)) {
                fclose($fh);
                return true;
            }
            $tail = substr($chunk, -32);
        }
        fclose($fh);
        return false;
    }

    public function findings(): array { return $this->findings; }
    public function referenced(): array { return $this->referenced; }
}

/* ------------------------------ 隔离 / 恢复 ------------------------------ */

function quarantine(Finding $f, string $qDir, $manifestFh): ?string
{
    $src = $f->path;
    if (!is_file($src)) return null;
    $dest = $qDir . '/' . date('Ymd-His') . '_'
        . strtr(trim(preg_replace('#[^A-Za-z0-9._-]+#', '_', $src), '_'), ['..' => '__']);
    // 目标名撞车就加随机后缀
    if (file_exists($dest)) $dest .= '_' . bin2hex(random_bytes(4));
    if (!@rename($src, $dest)) {
        // 跨文件系统时 rename 失败，退回复制+删除
        if (!@copy($src, $dest) || !@unlink($src)) {
            fwrite(STDERR, "隔离失败: {$src}\n");
            return null;
        }
    }
    chmod($dest, 0600);
    fwrite($manifestFh, json_encode([
        'time'       => date('c'),
        'action'     => 'quarantine',
        'original'   => $src,
        'quarantined'=> $dest,
        'sha256'     => hash_file('sha256', $dest),
        'type'       => $f->type,
        'severity'   => $f->severity,
        'reason'     => $f->reason,
        'affects'    => $f->affects,
    ], JSON_UNESCAPED_UNICODE) . "\n");
    return $dest;
}

function restore(string $manifestPath): int
{
    $restored = 0;
    foreach (file($manifestPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
        $rec = json_decode($line, true);
        if (!is_array($rec) || ($rec['action'] ?? '') !== 'quarantine') continue;
        $q = $rec['quarantined']; $orig = $rec['original'];
        if (!is_file($q)) { fwrite(STDERR, "隔离文件缺失: {$q}\n"); continue; }
        if (hash_file('sha256', $q) !== ($rec['sha256'] ?? '')) {
            fwrite(STDERR, "校验和不符，拒绝恢复: {$q}\n"); continue;
        }
        if (file_exists($orig)) { fwrite(STDERR, "原路径已存在，跳过: {$orig}\n"); continue; }
        if (!is_dir(dirname($orig))) mkdir(dirname($orig), 0755, true);
        if (rename($q, $orig)) $restored++;
    }
    return $restored;
}

/* ------------------------------ CLI 入口 ------------------------------ */

function usage(): never
{
    fwrite(STDERR, <<<TXT
用法:
  php patrol.php scan       --root=DIR [--root=DIR ...] [--no-ancestors] [--json] [-v]
  php patrol.php quarantine --root=DIR [--root=DIR ...] --quarantine-dir=DIR
                            [--reload-cmd="systemctl reload php-fpm"] [--no-ancestors] [-v]
  php patrol.php restore    --manifest=FILE
TXT);
    exit(2);
}

$args = $argv;
array_shift($args);
$cmd = array_shift($args) ?? usage();

$opts = ['root' => [], 'json' => false, 'verbose' => false, 'ancestors' => true,
         'quarantine-dir' => null, 'reload-cmd' => null, 'manifest' => null];
foreach ($args as $a) {
    if (preg_match('/^--([^=]+)(?:=(.*))?$/', $a, $m)) {
        [, $k, $v] = [$m[0], $m[1], $m[2] ?? true];
        match ($k) {
            'root'           => $opts['root'][] = $v,
            'json'           => $opts['json'] = true,
            'no-ancestors'   => $opts['ancestors'] = false,
            'quarantine-dir' => $opts['quarantine-dir'] = $v,
            'reload-cmd'     => $opts['reload-cmd'] = $v,
            'manifest'       => $opts['manifest'] = $v,
            'v', 'verbose'   => $opts['verbose'] = true,
            default          => usage(),
        };
    } else {
        usage();
    }
}

if ($cmd === 'restore') {
    if (!$opts['manifest']) usage();
    $n = restore($opts['manifest']);
    echo "已恢复 {$n} 个文件\n";
    exit(0);
}

if ($opts['root'] === []) usage();

$scanner = new Scanner($opts['verbose']);
foreach ($opts['root'] as $root) {
    $scanner->scanRoot($root, $opts['ancestors']);
}
$findings = $scanner->findings();

// 同一路径去重（一个文件可能同时是"被引用的载荷"和"图片马"），保留最高严重级
$byPath = [];
$rank = ['high' => 2, 'medium' => 1];
foreach ($findings as $f) {
    $key = realpath($f->path) ?: $f->path;
    if (!isset($byPath[$key]) || $rank[$f->severity] > $rank[$byPath[$key]->severity]) {
        $byPath[$key] = $f;
    }
}
$findings = array_values($byPath);

if ($cmd === 'scan') {
    if ($opts['json']) {
        echo json_encode(array_map(fn(Finding $f) => (array) $f, $findings),
            JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT), "\n";
    } else {
        if ($findings === []) {
            echo "未发现可疑项。\n";
        }
        foreach ($findings as $f) {
            echo strtoupper($f->severity) . "  [{$f->type}] {$f->path}\n";
            echo "    原因: {$f->reason}\n";
            if ($f->affects) echo "    影响范围: {$f->affects}\n";
        }
        echo "共 " . count($findings) . " 项发现。\n";
    }
    exit($findings === [] ? 0 : 1);
}

if ($cmd === 'quarantine') {
    if (!$opts['quarantine-dir']) usage();
    $qDir = rtrim($opts['quarantine-dir'], '/');
    if (!is_dir($qDir) && !mkdir($qDir, 0700, true)) {
        fwrite(STDERR, "无法创建隔离目录: {$qDir}\n");
        exit(2);
    }
    if (realpath($qDir) === false || str_starts_with(realpath($qDir), '/var/www')) {
        fwrite(STDERR, "警告: 隔离目录应位于 webroot 之外！\n");
    }
    $manifestPath = $qDir . '/manifest-' . date('Ymd-His') . '.jsonl';
    $mf = fopen($manifestPath, 'ab');

    // 先隔离配置文件（切断引用链），再隔离载荷文件
    usort($findings, fn($a, $b) => $a->type === 'config' ? -1 : ($b->type === 'config' ? 1 : 0));
    $done = 0;
    foreach ($findings as $f) {
        if (quarantine($f, $qDir, $mf) !== null) {
            echo "已隔离: {$f->path}\n";
            $done++;
        }
    }
    fclose($mf);
    echo "共隔离 {$done} 个文件，清单: {$manifestPath}\n";

    // .user.ini 被 PHP 缓存 user_ini.cache_ttl 秒（默认 300），
    // 不 reload 的话旧配置（指向已不存在的图片）还会残留生效几分钟。
    $ttl = (int) (ini_get('user_ini.cache_ttl') ?: 300);
    if ($opts['reload-cmd']) {
        echo "执行 reload: {$opts['reload-cmd']}\n";
        passthru($opts['reload-cmd'], $rc);
        if ($rc !== 0) fwrite(STDERR, "reload 命令返回 {$rc}，请手工确认 PHP-FPM 已重载\n");
    } else {
        echo "注意: .user.ini 会被 PHP 缓存约 {$ttl} 秒，"
            . "请尽快 reload PHP-FPM（如 systemctl reload php-fpm），"
            . "否则持久化配置在缓存过期前仍然生效。\n";
    }
    exit($done > 0 ? 1 : 0);
}

usage();
