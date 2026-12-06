<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Redaxo;

use rex_socket;
use RuntimeException;
use SecurityUpdateNotifier\Domain\Advisory;
use SecurityUpdateNotifier\Domain\TextSanitizer;

/**
 * Advisories zum REDAXO-Core von Packagist. Ergänzt die Changelogs, ersetzt sie nicht:
 * Die Datenbank hinkt nachweislich hinterher (siehe docs/ENTSCHEIDUNGEN.md).
 */
final class AdvisorySource
{
    private const string URL = 'https://packagist.org/api/security-advisories/?packages[]=redaxo/source';

    /** Sekunden. Kurz halten: Läuft der Cronjob im Frontend, wartet sonst ein Besucher mit. */
    private const int TIMEOUT = 10;

    /** Obergrenze für die Antwort (entpackt). Heute sind es rund 10 KB. */
    private const int MAX_BYTES = 1_048_576;

    /**
     * @return list<Advisory>
     */
    public function coreAdvisories(): array
    {
        $socket = rex_socket::factoryUrl(self::URL);
        $socket->setTimeout(self::TIMEOUT);
        $response = $socket->doGet();
        if (!$response->isOk()) {
            throw new RuntimeException('Packagist antwortet mit HTTP ' . $response->getStatusCode());
        }

        $length = $response->getHeader('content-length');
        if (is_numeric($length) && (int) $length > self::MAX_BYTES) {
            throw new RuntimeException('Packagist-Antwort zu groß (' . $length . ' Bytes)');
        }
        $body = '';
        while (false !== ($chunk = $response->getBufferedBody(8192))) {
            $body .= $chunk;
            if (strlen($body) > self::MAX_BYTES) {
                throw new RuntimeException('Packagist-Antwort zu groß (über ' . self::MAX_BYTES . ' Bytes)');
            }
        }
        if ('' === trim($body)) {
            throw new RuntimeException('Packagist lieferte eine leere Antwort');
        }

        $data = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
        $list = is_array($data) ? ($data['advisories']['redaxo/source'] ?? []) : [];

        $advisories = [];
        foreach (is_array($list) ? $list : [] as $item) {
            if (!is_array($item) || !isset($item['affectedVersions'])) {
                continue;
            }
            $advisories[] = new Advisory(
                TextSanitizer::identifier((string) ($item['remoteId'] ?? $item['advisoryId'] ?? '')),
                TextSanitizer::text((string) ($item['title'] ?? '')),
                TextSanitizer::identifier((string) ($item['severity'] ?? '')),
                (string) $item['affectedVersions'], // nur für den Versionsvergleich, wird nicht ausgegeben
                TextSanitizer::url((string) ($item['link'] ?? '')),
            );
        }

        return $advisories;
    }
}
