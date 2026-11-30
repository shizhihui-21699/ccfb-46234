<?php
declare(strict_types=1);

/**
 * 投稿入口示例：作者上传稿件 / 附图。
 *
 * 部署要点：
 *  - STORAGE_DIR 必须在 webroot 之外（本例为 /var/journal/storage）。
 *  - 作者下载稿件走 download.php 鉴权后 readfile()，不直接暴露存储路径。
 *  - 若历史原因必须保留 webroot 内的上传目录，务必在服务器层禁用该目录的
 *    PHP 引擎（见 README 的 nginx/Apache 片段），并确认该目录不存在
 *    .user.ini / .htaccess（用 bin/patrol.php 巡检）。
 */

require __DIR__ . '/../src/UploadHandler.php';

const STORAGE_DIR = '/var/journal/storage';   // webroot 之外

header('Content-Type: application/json; charset=utf-8');

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    echo json_encode(['ok' => false, 'error' => 'method not allowed']);
    exit;
}

// TODO: 登录态 / CSRF / 投稿记录鉴权，按现有系统接入。

$handler = new UploadHandler(STORAGE_DIR);
$results = [];
$errors  = [];

foreach ($_FILES as $field => $file) {
    // 支持多文件字段（name="files[]"）
    $items = is_array($file['name'])
        ? array_map(fn($i) => array_combine(array_keys($file), array_column($file, $i))
            ?: array_map(fn($k) => $file[$k][$i], array_keys($file)), array_keys($file['name']))
        : [$file];

    foreach ($items as $item) {
        try {
            $meta = $handler->store($item);
            // 此处把 $meta 写入稿件附件表（stored_name / original_name / sha256 / 投稿 ID）
            $results[] = [
                'field'  => $field,
                'name'   => $meta['original_name'],
                'stored' => $meta['stored_name'],
                'sha256' => $meta['sha256'],
            ];
        } catch (UploadSecurityException $e) {
            // 安全拒绝：记录审计日志（攻击尝试需要可追溯）
            error_log('[upload-rejected] ' . $e->getMessage()
                . ' ip=' . ($_SERVER['REMOTE_ADDR'] ?? '-'));
            $errors[] = ['field' => $field, 'name' => $item['name'] ?? '', 'error' => $e->getMessage()];
        }
    }
}

http_response_code($errors && !$results ? 422 : 200);
echo json_encode(['ok' => $errors === [], 'stored' => $results, 'rejected' => $errors],
    JSON_UNESCAPED_UNICODE);
