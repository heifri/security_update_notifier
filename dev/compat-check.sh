#!/bin/sh
# Prüft, gegen welche REDAXO-Versionen das AddOn API-kompatibel ist.
#
# Aufruf (ohne lokales PHP, im AddOn-Ordner):
#   docker run --rm -v "$PWD":/app -w /app composer:2 sh dev/compat-check.sh
#   docker run --rm -v "$PWD":/app -w /app composer:2 sh dev/compat-check.sh 5.15.0 5.16.0
#
# Je Version: redaxo/source nach tools/compat/<version> laden (einmalig; die Sperre für Versionen
# mit Sicherheitslücken ist dort abgeschaltet – die Dateien werden nur gelesen), dann
#  - PHPStan (Stufe 2) gegen genau diesen Quellcode: unbekannte Klassen/Methoden, falsche Argumentzahl
#  - geforderte PHP-Version laut composer.json
#  - kennt der Paketmanager default_config? hat rex_user die Spalte email?

cd "$(dirname "$0")/.." || exit 1
VERSIONS="${*:-5.10.0 5.11.0 5.12.0 5.13.0 5.14.0 5.15.0 5.16.0 5.17.0 5.18.0 5.19.0 5.20.0 5.21.0}"

for v in $VERSIONS; do
    dir="tools/compat/$v"
    if [ ! -d "$dir/vendor/redaxo/source/redaxo" ]; then
        rm -rf "$dir"
        mkdir -p "$dir"
        echo '{}' > "$dir/composer.json"
        # Composer sperrt Versionen mit bekannten Sicherheitslücken – hier gewollt alte Versionen.
        # Unbedenklich: Die Dateien werden nur von PHPStan gelesen, nie ausgeführt (tools/ ist weder
        # im Paket noch in Git). Die Sperre gilt nur in diesem Prüf-Ordner nicht.
        composer config --working-dir="$dir" policy.advisories.block false 2>/dev/null \
            || composer config --working-dir="$dir" audit.block-insecure false 2>/dev/null
        if ! log=$(COMPOSER_NO_SECURITY_BLOCKING=1 composer require --working-dir="$dir" --no-interaction --no-progress \
                --ignore-platform-reqs --no-plugins --no-scripts "redaxo/source:$v" 2>&1); then
            echo "=== REDAXO $v: konnte nicht geladen werden:"
            echo "$log" | tail -8 | sed 's/^/    /'
            continue
        fi
    fi
    src="$PWD/$dir/vendor/redaxo/source/redaxo/src"

    php=$(php -r '$c = json_decode(file_get_contents($argv[1]), true); echo $c["require"]["php"] ?? "?";' "$dir/vendor/redaxo/source/composer.json")
    grep -q "default_config" "$src/core/lib/packages/manager.php" 2>/dev/null && dc="ja" || dc="NEIN"
    grep -rqs "rex_sql_column('email'" "$src" && mail="ja" || mail="NEIN"

    echo "=== REDAXO $v   PHP $php   default_config: $dc   rex_user.email: $mail"
    out=$(REX_SRC="$src" tools/vendor/bin/phpstan analyse -c dev/phpstan-compat.neon --no-progress --error-format=raw --memory-limit=1G 2>&1 | grep -v '^Note:' | grep -v '^[[:space:]]*$')
    if [ -z "$out" ]; then
        echo "    PHPStan: keine fehlenden Klassen/Methoden"
    else
        echo "$out" | sed 's|^/app/||; s/^/    /' | head -40
    fi
done
