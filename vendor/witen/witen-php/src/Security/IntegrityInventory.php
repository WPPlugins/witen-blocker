<?php

declare(strict_types=1);

namespace Witen\Security;

final class IntegrityInventory
{
    /** Collect bounded PHP source paths; the caller supplies the installation root. */
    public static function paths(string $root): array
    {
        $root = realpath($root);
        if ($root === false) {
            throw new \InvalidArgumentException('Invalid integrity root.');
        }
        $filter = new \RecursiveCallbackFilterIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS), static function (\SplFileInfo $file): bool {
            return !$file->isLink() && (!$file->isDir() || !in_array($file->getFilename(), ['tmp', 'cache', 'logs', 'log', '.git', 'node_modules', 'vendor'], true));
        });
        $paths = [];
        $visited = 0;
        foreach (new \RecursiveIteratorIterator($filter) as $file) {
            if (++$visited > 100000) {
                throw new \RuntimeException('Integrity inventory exceeds 100,000 files.');
            }
            if (!$file->isFile() || !in_array(strtolower($file->getExtension()), ['php', 'phtml', 'inc'], true)) {
                continue;
            }
            $paths[] = substr($file->getPathname(), strlen($root) + 1);
            if (count($paths) > 20000) {
                throw new \RuntimeException('Integrity inventory exceeds 20,000 PHP files.');
            }
        }
        sort($paths);
        return $paths;
    }
}
