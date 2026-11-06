<?php
declare(strict_types=1);

namespace Witen\Security;

use Witen\EventCategories;

final class RequestClassifier
{
    /**
     * Detect an injected remote image attribute in a WordPress comment author.
     *
     * CVE-2026-3844 abuses Breeze's avatar HTML parser: author text becomes an
     * alt attribute, then src/srcset text inside it is mistaken for an image URL.
     * Inspect only the decoded author field, never ordinary comment content.
     * No URL is fetched and neither a particular host nor filename is required.
     */
    public static function isWordPressCommentAvatarInjection(mixed $author): bool
    {
        if (!is_string($author) || $author === '') {
            return false;
        }
        return preg_match('~src(?:set)?\\s*=\\s*[\x22\x27]?(?:https?:)?//[^\\s\x22\x27<>]+~i', $author) === 1;
    }

    /**
     * Detect parent-directory segments in a WordPress pagename query variable.
     *
     * WordPress decodes this value again when selecting page templates. Inspect
     * the original and two decoded forms, including Windows path separators.
     * The caller supplies WordPress's resolved value, not arbitrary form text.
     * This identifies an attempt; it does not establish successful exploitation.
     */
    public static function isWordPressTemplateTraversal(mixed $pageName): bool
    {
        if (!is_string($pageName) || $pageName === '' || strlen($pageName) > 65536) {
            return false;
        }
        for ($pass = 0; $pass < 3; $pass++) {
            $path = str_replace('\\', '/', $pageName);
            if (preg_match('#(?:^|/)\.\.[. ]*(?:/|$)#', $path) === 1) {
                return true;
            }
            $decoded = urldecode($pageName);
            if ($decoded === $pageName) {
                break;
            }
            $pageName = $decoded;
        }
        return false;
    }

    /** @param list<string> $nativeStacks */
    public function __construct(private readonly array $nativeStacks = []) {}

    /** @return list<array{category:string,confidence:string,reason:string,identity?:string}> */
    public function classify(string $method, string $uri, string $userAgent, bool $authenticated = false): array
    {
        if ($authenticated) return [];
        $path = $this->path($uri);
        $query = strtolower(rawurldecode((string) (parse_url(substr($uri, 0, 4096), PHP_URL_QUERY) ?: '')));
        $findings = [];
        if ($this->contains($path, ['/.git/', '/.env', '/.aws/', '/.docker/', '/config.php', '/settings.php', '/web.config']))
            $findings[] = $this->finding(EventCategories::SENSITIVE_FILE_PROBE, 'high', 'Sensitive configuration or repository path');
        if (str_contains($path, '../') || str_contains(rawurldecode($path), '../'))
            $findings[] = $this->finding(EventCategories::PATH_TRAVERSAL, 'high', 'Directory traversal sequence');
        if ($this->contains($query, ['union select', 'sleep(', 'benchmark(', '../', '<script', 'php://']))
            $findings[] = $this->finding(EventCategories::MALICIOUS_INPUT, 'high', 'Exploit-shaped query input');
        if ($this->isWebshellProbe($uri))
            $findings[] = $this->finding(EventCategories::WEBSHELL_PROBE, 'high', 'Executable file in a commonly writable path');
        $stack = $this->contextMismatch($method, $uri, false);
        if ($stack !== null) $findings[] = $this->finding(EventCategories::CONTEXT_MISMATCH, 'medium', ucfirst($stack) . ' endpoint requested from a different application stack', $stack);
        $bot = $this->bot($userAgent);
        if ($bot !== null) $findings[] = $bot;
        return $findings;
    }

    public function submissionCategory(string $method, string $uri, array $routes): ?string
    {
        if (strtoupper(trim($method)) !== 'POST' || count($routes) > 100) return null;
        $path = $this->path($uri);
        foreach ($routes as $category => $needles) {
            if (!is_string($category) || !preg_match('/^[a-z][a-z0-9_-]{0,79}$/D', $category) || !is_array($needles)) continue;
            if ($this->contains($path, array_slice(array_filter($needles, 'is_string'), 0, 50))) return $category;
        }
        return null;
    }

    public function contextMismatch(string $method, string $uri, bool $authenticated = false): ?string
    {
        if ($authenticated) return null;
        return $this->foreignStack($this->path($uri), strtolower(rawurldecode((string) (parse_url(substr($uri, 0, 4096), PHP_URL_QUERY) ?: ''))));
    }

    public function probeCategory(string $uri): ?string
    {
        $path = $this->path($uri);
        if ($path === '/.git' || str_starts_with($path, '/.git/')) return 'git_access';
        if ($this->isWebshellProbe($uri)) return 'webshell_probe';
        if (in_array($path,['/.env','/secrets.json','/wp-config.php'],true)||$this->contains($path, ['/.aws/','/.docker/','/phpmyadmin/','/wp-login.php','/xmlrpc.php','/backup/'])) return 'sensitive_file_probe';
        return null;
    }

    public function isWebshellProbe(string $uri): bool
    {
        $path=$this->path($uri);$base=basename($path);
        if($base==='shell'&&str_contains($path,'/wp-content/plugins/'))return true;
        if(in_array($base,['b.php','m.php','mini.php','shell.php','upload.php','system.php','system_log.php','backup.php','config.php','wp.php','classwithtostring.php','chosen.php','packed.php','worksec.php','bolt.php','bless.php','shadow-bot.php','tinyfilemanager.php','lock360.php'],true)||(str_starts_with($base,'shell')&&str_ends_with($base,'.php')))return true;
        return str_ends_with($base,'.php')&&$this->contains($path,['/wp-content/uploads/','/wp-content/upgrade/','/uploads/','/upload/','/storage/framework/views/','/cache/','/tmp/']);
    }

    private function bot(string $userAgent): ?array
    {
        $agent = strtolower(substr($userAgent, 0, 1000));
        foreach ([
            EventCategories::BOT_ATTACK_TOOL => ['high', 'Known security scanning tool', ['sqlmap','nikto','masscan','zgrab','nuclei','gobuster','dirbuster','acunetix']],
            EventCategories::BOT_AI_CRAWLER => ['medium', 'AI crawler identity claimed by User-Agent', ['gptbot','claudebot','anthropic-ai','ccbot','bytespider','google-extended']],
            EventCategories::BOT_SEARCH_CRAWLER => ['low', 'Search crawler identity is unverified', ['googlebot','bingbot','duckduckbot','yandexbot','baiduspider']],
            EventCategories::BOT_AUTOMATION => ['low', 'Generic automated HTTP client', ['curl/','wget/','python-requests','go-http-client','libwww-perl']],
        ] as $category => [$confidence, $reason, $names]) {
            foreach ($names as $name) if (str_contains($agent, $name)) return $this->finding($category, $confidence, $reason, rtrim($name, '/'));
        }
        return null;
    }

    private function foreignStack(string $path, string $query): ?string
    {
        $stacks = [
            'wordpress'=>['/wp-admin/','/wp-content/','/wp-login.php','/xmlrpc.php','/wp-json/'],
            'joomla'=>['/administrator/','/components/com_','/media/com_'],
            'drupal'=>['/core/install.php','/sites/default/','/vendor/drush/','/drupal/'],
            'magento'=>['/app/etc/env.php','/pub/static/','/customer/account/login/','/magento/'],
            'laravel'=>['/_ignition/','/storage/logs/laravel.log','/artisan','/telescope/'],
            'django'=>['/__debug__/','/django-admin/','/admin/jsi18n/','/manage.py'],
        ];
        foreach ($stacks as $stack => $needles) if (!in_array($stack, $this->nativeStacks, true) && $this->contains($path, $needles)) return $stack;
        return !in_array('joomla', $this->nativeStacks, true) && str_contains($query, 'option=com_') ? 'joomla' : null;
    }

    private function path(string $uri): string { $candidate=explode('?',trim(substr($uri,0,4096)),2)[0];if($candidate===''||$candidate[0]!=='/')return'/';$path=strtolower('/'.ltrim(rawurldecode($candidate),'/'));return preg_replace('#/+#','/',$path)??$path; }
    private function contains(string $value, array $needles): bool { foreach ($needles as $needle) if ($needle !== '' && str_contains($value, $needle)) return true; return false; }
    private function finding(string $category, string $confidence, string $reason, ?string $identity = null): array { return array_filter(compact('category','confidence','reason','identity'), static fn($value):bool=>$value!==null); }
}
