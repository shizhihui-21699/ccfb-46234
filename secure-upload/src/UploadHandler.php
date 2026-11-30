<?php
declare(strict_types=1);

/**
 * 安全上传处理 —— 高校学报投稿系统
 *
 * 设计目标：任何上传内容都不能改变 PHP 解释器或 Web 服务器的行为。
 *
 * 防线（纵深）：
 *  1. 存储目录在 webroot 之外，上传文件根本不可被直接执行/包含；
 *  2. 文件名由服务端重新生成（随机名 + 固定后缀），攻击者无法决定落盘文件名，
 *     因此永远不可能落出 `.user.ini` / `.htaccess` 这类被解释器读取的名字；
 *  3. 扩展名白名单 + 禁存名单（解释器/服务器配置文件名、可执行后缀）双重校验，
 *     大小写、尾部点/空格、多重扩展名变体全部归一化后比对；
 *  4. MIME 嗅探（finfo）与声明类型比对；图片强制用 GD 重编码，
 *     剥除任何附加在图片里的 PHP 代码（图片马失效）；
 *  5. 落盘权限 0640，属主为 PHP 进程用户，无可执行位。
 */

final class UploadSecurityException extends RuntimeException {}

final class UploadHandler
{
    /** 永远拒绝的扩展名（小写，归一化后比对）。 */
    private const FORBIDDEN_EXTENSIONS = [
        // PHP 及其等价物
        'php', 'php2', 'php3', 'php4', 'php5', 'php7', 'php8',
        'phtml', 'pht', 'phar', 'phps', 'inc', 'module',
        // 其他可执行/脚本
        'cgi', 'pl', 'py', 'pyc', 'rb', 'sh', 'bash', 'zsh',
        'asp', 'aspx', 'asa', 'cer', 'cdx', 'jsp', 'jspx', 'war',
        'exe', 'dll', 'so', 'dylib', 'com', 'bat', 'cmd', 'msi', 'scr',
        // 服务器 / 解释器配置（上传目录里出现即危险）
        'htaccess', 'htpasswd', 'ini', 'user', 'conf', 'config',
        'cnf', 'env', 'properties', 'xml' /* web.config 等 */,
    ];

    /**
     * 永远拒绝的落盘文件名（归一化：小写、去尾部点和空格后比对）。
     * 覆盖 .user.ini 的大小写变体、Apache/Nginx/IIS 配置、以及
     * Windows 下 "user.ini." / "user.ini " 之类的绕过写法。
     */
    private const FORBIDDEN_BASENAMES = [
        '.user.ini', 'user.ini', 'php.ini', 'php-fpm.conf',
        '.htaccess', '.htpasswd', 'web.config', 'global.asa',
        '.env', 'composer.json', 'composer.lock',
    ];

    /** 允许的扩展名 => 允许的 finfo MIME 前缀/精确值。 */
    private const ALLOWED = [
        'pdf'  => ['application/pdf'],
        'doc'  => ['application/msword'],
        'docx' => ['application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'application/zip'],
        'tex'  => ['text/plain', 'text/x-tex', 'application/x-tex', 'application/octet-stream'],
        'bib'  => ['text/plain', 'application/octet-stream'],
        'zip'  => ['application/zip', 'application/x-zip-compressed'],
        'jpg'  => ['image/jpeg'],
        'jpeg' => ['image/jpeg'],
        'png'  => ['image/png'],
        'gif'  => ['image/gif'],
        'tif'  => ['image/tiff'],
        'tiff' => ['image/tiff'],
    ];

    private const IMAGE_EXTS = ['jpg', 'jpeg', 'png', 'gif'];

    /** 单个文件上限：50 MB（按学报稿件实际调整）。 */
    private int $maxBytes = 50 * 1024 * 1024;

    public function __construct(
        private readonly string $storageDir,   // 必须在 webroot 之外
    ) {
        if (!is_dir($this->storageDir) || !is_writable($this->storageDir)) {
            throw new RuntimeException("存储目录不存在或不可写: {$this->storageDir}");
        }
    }

    /**
     * 处理一个 $_FILES 条目，返回落盘后的元信息。
     *
     * @return array{stored_name:string, stored_path:string, original_name:string,
     *               ext:string, mime:string, size:int, sha256:string}
     */
    public function store(array $file): array
    {
        if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
            throw new UploadSecurityException('上传失败，错误码: ' . ($file['error'] ?? 'unknown'));
        }
        $tmp  = $file['tmp_name'];
        $size = (int) $file['size'];
        if ($size <= 0 || $size > $this->maxBytes) {
            throw new UploadSecurityException('文件大小超出允许范围');
        }
        if (!is_uploaded_file($tmp) && PHP_SAPI !== 'cli') {
            throw new UploadSecurityException('非法的临时文件');
        }

        $original = (string) ($file['name'] ?? '');
        $ext      = $this->validateFilename($original);
        $mime     = $this->sniffMime($tmp);
        $this->validateMime($ext, $mime, $original);

        // 图片强制重编码：任何附加在像素数据之后的 PHP 代码都会被剥掉。
        if (in_array($ext, self::IMAGE_EXTS, true)) {
            $tmp = $this->reencodeImage($tmp, $ext);
        }

        // 服务端生成文件名 —— 上传者对落盘文件名零控制。
        $storedName = date('Y/m/') . bin2hex(random_bytes(16)) . '.' . $ext;
        $storedPath = $this->storageDir . '/' . $storedName;
        $dir = dirname($storedPath);
        if (!is_dir($dir) && !mkdir($dir, 0750, true) && !is_dir($dir)) {
            throw new RuntimeException("无法创建存储子目录: {$dir}");
        }
        if (!move_uploaded_file($tmp, $storedPath) && !rename($tmp, $storedPath)) {
            throw new RuntimeException('落盘失败');
        }
        chmod($storedPath, 0640);

        return [
            'stored_name'   => $storedName,
            'stored_path'   => $storedPath,
            'original_name' => $original,
            'ext'           => $ext,
            'mime'          => $mime,
            'size'          => $size,
            'sha256'        => hash_file('sha256', $storedPath),
        ];
    }

    /**
     * 文件名归一化校验。任何能影响解释器/服务器行为的名字一律拒绝。
     */
    private function validateFilename(string $original): string
    {
        $base = basename(str_replace('\\', '/', $original));
        if ($base === '' || $base === '.' || $base === '..') {
            throw new UploadSecurityException('非法文件名');
        }

        // 归一化：小写 + 去掉尾部点/空格（Windows 写入时会自动去掉，攻击者常用此绕过）
        $normalized = strtolower(rtrim($base, ". \t\n\r\0\x0B"));

        // 1) 配置文件名黑名单（命中即拒，不看扩展名）
        if (in_array($normalized, self::FORBIDDEN_BASENAMES, true)) {
            throw new UploadSecurityException("禁止上传该文件名: {$base}");
        }
        // 点开头的隐藏文件一律拒绝（.user.ini、.htaccess 都是隐藏文件；
        // 正常稿件没有以点开头命名的合理需求）
        if (str_starts_with($normalized, '.')) {
            throw new UploadSecurityException("禁止上传隐藏文件: {$base}");
        }

        // 2) 逐段检查所有扩展名，堵住 "shell.php.jpg" 这类多重后缀
        $parts = explode('.', $normalized);
        array_shift($parts); // 主名
        if ($parts === []) {
            throw new UploadSecurityException('缺少扩展名');
        }
        foreach ($parts as $p) {
            if (in_array($p, self::FORBIDDEN_EXTENSIONS, true)) {
                throw new UploadSecurityException("禁止的扩展名: .{$p}");
            }
        }

        // 3) 最终扩展名必须在白名单内
        $ext = end($parts);
        if (!array_key_exists($ext, self::ALLOWED)) {
            throw new UploadSecurityException("不允许的文件类型: .{$ext}");
        }
        return $ext;
    }

    private function sniffMime(string $path): string
    {
        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $mime  = $finfo->file($path);
        if ($mime === false) {
            throw new UploadSecurityException('无法识别文件类型');
        }
        return $mime;
    }

    private function validateMime(string $ext, string $mime, string $original): void
    {
        foreach (self::ALLOWED[$ext] as $allowed) {
            if ($mime === $allowed || str_starts_with($mime, $allowed . ';')) {
                return;
            }
        }
        throw new UploadSecurityException(
            "文件内容与扩展名不符: {$original} (声明 .{$ext}，实际 {$mime})"
        );
    }

    /**
     * GD 重编码图片，剥除一切非像素数据（EXIF 注释、附加的 PHP 代码等）。
     * 返回重编码后的临时文件路径。
     */
    private function reencodeImage(string $path, string $ext): string
    {
        $img = match ($ext) {
            'jpg', 'jpeg' => @imagecreatefromjpeg($path),
            'png'         => @imagecreatefrompng($path),
            'gif'         => @imagecreatefromgif($path),
            default       => false,
        };
        if ($img === false) {
            throw new UploadSecurityException('图片内容损坏或格式不符');
        }
        $clean = tempnam(sys_get_temp_dir(), 'up_');
        $ok = match ($ext) {
            'jpg', 'jpeg' => imagejpeg($img, $clean, 90),
            'png'         => imagepng($img, $clean, 6),
            'gif'         => imagegif($img, $clean),
        };
        if (!$ok) {
            @unlink($clean);
            throw new UploadSecurityException('图片重编码失败');
        }
        return $clean;
    }
}
