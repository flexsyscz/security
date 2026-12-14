# CLAUDE.md

Knihovna `flexsyscz/security`: autorizace v Nette presenterech (ACL nad `Nette\Security\Permission`, kontrola role nebo přihlášení přes traity a atributy), autorizace entit Nextras ORM a `LoggedUser` s přístupem k entitě uživatele.

Společná pravidla knihoven (PHP verze, DressCode, CI, konvence, vydávání) jsou v nadřazeném `../CLAUDE.md`. Tady je jen to, co je specifické pro tento balíček.

## Prostředí

- Závislosti: `nette/application ^3.2`, `nette/security ^3.2`, `nette/robot-loader ^4.0`, `nette/utils ^4.0`, `nextras/orm ^5.0`, `flexsyscz/application ^1.0` (rozhraní `Injectable`), `flexsyscz/model ^2.1` (generický `UsersFacade`), `flexsyscz/file-system ^2.0` (jen kvůli signatuře konstruktoru `EntityAuthorizator`). Dev: `nette/tester`, `phpstan/phpstan-nette` (PHPStan 2).
- Tranzitivně jsou potřeba rozšíření `calendar`, `gd`, `fileinfo`, `iconv` (a `exif` u `file-system` 2.0), CI je instaluje.
- Autoload: PSR-4 `Flexsyscz\Security\` → `src/`, testovací fixtures `Tests\Resources\` → `tests/Resources/`.

## Příkazy

```sh
./run-tests.sh           # PHPStan + testy na PHP 8.1–8.4
./check-cs.sh            # DressCode kontrola
./fix-cs.sh              # DressCode oprava
```

## Struktura

- `src/Authorizator/Permission.php`: potomek `Nette\Security\Permission`, `loadResources()` najde přes RobotLoader v `appDir` neabstraktní třídy implementující `Nette\Security\Resource` a přidá je jako zdroje (už přidané přeskočí). Návratový typ `self` nelze změnit na `static` (rozbilo by potomky).
- `src/Authorizator/Privilege.php`: enum privilegií `View`, `Create`, `Update`, `Delete`.
- `src/Authorizator/Attributes/`: `RequiredPermission` (`$privileges`), `AllowedRole` (`$roles`). Přijímají string i `BackedEnum`, jsou opakovatelné, jen na třídu a metodu. Čtou se přes `newInstance()` s `IS_INSTANCEOF`.
- `src/Authorizator/Traits/`: traity pro presenter (`@phpstan-require-extends Presenter`), každý definuje `checkPermissions(mixed $element): bool`. Volá ho `checkRequirements()` presenteru v aplikaci (ve `framework` v `BasePresenter`). Nette ho volá pro třídu a pak pro každou `action*`/`render*`/`handle*` metodu.
  - `AuthenticationRequired`: stačí přihlášení.
  - `RoleRequired`: role z `#[AllowedRole]`, metoda bez atributu přebírá atribut třídy.
  - `AccessControlList`: nejdřív signál (handler presenteru, nebo továrna komponenty nejvyšší úrovně, bez atributu povolen), pak element (privilegia z atributu, metoda bez atributu přebírá třídu, jinak všechna privilegia na zdroji). Vše přes injektovaný `$acl`. Výsledek se počítá vždy znovu, `$authorized` jen ukládá poslední výsledek. Pomocné privátní metody mají prefix `acl`, aby nekolidovaly s metodami presenteru.
- `src/Authorizator/EntityAuthorizator.php` + `AuthorizableEntity`: `authorize()` zavolá `onAuthorize(LoggedUser)`, jen `true` povolí, entita bez metody je povolena. Parametry konstruktoru `AppDirectory`/`TempDirectory` se nepoužívají (zpětná kompatibilita, výjimka v `phpstan.neon`).
- `src/User/LoggedUser.php`: `getEntity()` vrací `null` bez dotazu, když uživatel není přihlášený.
- `tests/`: Nette Tester, `TestCase` s `@testCase`. `TempDir` (`tests/temp/<pid>`) z bootstrapu.
  - `tests/Resources/TestPresenter.php`: presenter bez spuštění, `withUser()` a `receiveSignal('a-b-signal')` (nastaví privátní stav `Presenter` přes closure).
  - `tests/Resources/Orm/`: in-memory model Nextras ORM (`TestMapper`), `OrmFactory::create()` musí proběhnout před vytvořením entity (metadata).
  - `tests/Resources/Acl/`: fixtures pro `Permission::loadResources()`.
- `framework` z balíčku používá jen `AuthenticationRequired` a `LoggedUser` (závislost `^2.1`).

## Stav projektu

- Vydaná verze **v2.1.1** (tag na `main`, 2026-05-19). Tagy v2.x leží na `main`, větev `release/2.1` neexistuje. Řada 1.x je ve větvi `v1.0` (jméno koliduje s tagem `v1.0`).
- Opravy pro **v2.2** (body A, B a C z analýzy níže) jsou ve větvi `fixes-2.2`, PR #1 na GitHubu (2026-12-14), CI zelené. `CHANGELOG.md` sekce 2.2 je „unreleased“.
- Změny se dělají ve vlastní větvi a do `main` jdou přes pull request na GitHubu.
- Zbývá: merge PR #1, vydání v2.2 podle `../CLAUDE.md` (datum v `CHANGELOG.md`, tag `v2.2` na `main`, větev `release/2.2`), ve `framework` zvednout závislost na `^2.2`.

## Analýza kódu (2026-12-14)

Výchozí stav: PHPStan 1 hlásil 4 chyby v atributech a traity neanalyzoval (v `src/` nebyly použité). Testy neexistovaly. Stav ✅ = hotovo pro 2.2.

### A. Chyby

1. ✅ `AccessControlList`: trvalý `$authorized` — úspěšná kontrola třídy povolila každou další metodu i bez jejího privilegia.
2. ✅ `AccessControlList`: signály vnořených komponent (`grid-filter-submit`) se nekontrolovaly. Atributy na `handle*` uvnitř komponent se nekontrolují dál (mimo dosah traitu presenteru).
3. ✅ `AccessControlList`: signály se ověřovaly autorizátorem z `User` místo injektovaného `$acl`.
4. ✅ `AccessControlList`: chyba ACL nechala výsledek podle předchozího stavu. Teď zakáže přístup. Flash zprávu s textem výjimky zatím ponechává (viz plán 3.0).
5. ✅ `RoleRequired` padal se stringovou rolí.
6. ✅ `RequiredPermission` s enumem `Privilege` padal na `TypeError`.
7. ✅ `EntityAuthorizator` přestavoval index RobotLoaderu při každém requestu a načítal všechny třídy aplikace.
8. ✅ `LoggedUser::getEntity()` volal `getById(null)`.
9. ✅ `Permission::loadResources()` padal při již přidaném zdroji, přidával i rozhraní rozšiřující `Resource`.
10. ✅ `composer.json`: chybějící `flexsyscz/file-system` a `nette/application`, nepoužitý `tracy/tracy`.

### B. Vylepšení

1. ✅ Typované, opakovatelné atributy s omezeným cílem.
2. ✅ Traity kontrolované PHPStanem (`@phpstan-require-extends`, testovací presentery).
3. ✅ Rozhraní `AuthorizableEntity`.
4. ✅ `Permission` bez nepoužité šablony `@template T`.
5. ✅ `RoleRequired` i `AccessControlList`: metoda bez atributu přebírá atribut třídy (dřív `RoleRequired` takovou metodu zakázal).
6. ✅ `readme.md`.

### C. Převod na cílový stav knihoven

1. ✅ `composer.json` (PSR-4, `8.1 - 8.4`, `dev-main: 2.2-dev`, PHPStan 2, bez `nette/coding-standard`).
2. ✅ DressCode, skripty z `file-system`.
3. ✅ PHPStan level 9 pro `src` i `tests`.
4. ✅ Testy.
5. ✅ CI, `.gitattributes`, `CHANGELOG.md`, `LICENSE`.
6. ✅ Remote `github-security` (repozitář `flexsyscz/security`, s CI).

## Plán pro 3.0 (změny rozbíjející zpětnou kompatibilitu)

- `EntityAuthorizator`: odebrat parametry konstruktoru `AppDirectory`/`TempDirectory` a závislost na `flexsyscz/file-system`, vyžadovat rozhraní `AuthorizableEntity` místo duck typingu `onAuthorize`.
- `AccessControlList`: nevolat `flashError()` z knihovny (text výjimky ACL se dostane k uživateli), chybu zalogovat nebo nechat probublat.
- Zrušit `setAuthorized()` (veřejný zápis stavu autorizace).
- Zvážit jednu službu autorizátoru presenteru místo logiky v traitech. Rozhodnout, jestli element bez atributů v `AccessControlList` vyžaduje všechna privilegia na zdroji, nebo jen přístup ke zdroji.
- Atributy `final`.
