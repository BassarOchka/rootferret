<div align="center">

<img src="docs/site/ferret-hi.gif" width="159" height="177" alt="Пиксельный хорёк в тёмной маске машет лапой">

# RootFerret

**Выкапывает CVE, руткиты и вирусы на ваших серверах.**

Ставится у себя. Один дашборд, маленький агент на каждом сервере, Linux и Windows.

[English](README.md) · [Развёртывание](#развёртывание) · [Безопасность](SECURITY.md) · [История версий](CHANGELOG.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/servers-dark.png">
  <img src="docs/servers-light.png" alt="Список серверов по проектам с открытыми CVE и результатами проверок" width="860">
</picture>

</div>

> [!NOTE]
> RootFerret активно дорабатывается: будут новые функции и изменения между версиями. Перед обновлением загляните в [историю версий](CHANGELOG.md). Об ошибках и идеях пишите в [Issues](https://github.com/BassarOchka/rootferret/issues), а об уязвимостях так, как описано в [SECURITY.md](SECURITY.md).

## Что умеет

**Находит**

- **CVE:** сверяет пакеты с бюллетенями самих дистрибутивов и показывает, в какой версии исправлено. Первыми идут те, что [уже используют в реальных атаках](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- **Приложения:** зависимости npm, PyPI, Go, Java, PHP, Ruby, Rust и .NET.
- **Контейнеры и образы:** всё, что внутри запущенных контейнеров Docker, Podman и Kubernetes, и образы Docker и Podman, которые просто лежат на сервере.
- **Руткиты:** скрытые процессы, подгружаемые библиотеки, неподписанные модули ядра, бесхозные setuid-файлы, закрепление через WMI и Winlogon в Windows.
- **Вирусы:** ClamAV или Microsoft Defender, веб-шеллы, процессы из временных папок и из памяти.
- **SQL-инъекции:** попытки атак в логах nginx, Apache, Caddy и IIS.
- **Изменения и доступ:** правки критичных конфигов, лишние root-учётки, пустые пароли, слабые настройки SSH и RDP, открытые порты.

**Помогает**

- **Доказательства, а не просто красная лампочка:** у каждой находки есть точные пути и команды для ручной проверки.
- **Политики:** в дашборде выбираете, что проверять на каких серверах. По умолчанию агент проверяет только то, что нашёл: нет Docker, нет и скана контейнеров. На странице сервера видно, что не проверяется и почему.
- **Алерты:** Telegram, Slack, почта, webhook. Одно короткое сообщение, сгруппированное по пакетам, самое опасное сверху.
- **Разбор нейронкой, по желанию:** OpenRouter, OpenAI, Anthropic или локальная модель объяснит, что чинить первым. Пока вы не нажали кнопку, ничего не отправляется.
- **Командная работа:** локальные учётки, Active Directory / LDAP, роли админа и наблюдателя, папки, prod / staging / dev.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/server-dark.png">
  <img src="docs/server-light.png" alt="Страница сервера: проверки с путями и командами" width="860">
</picture>

<sub>На скриншотах демонстрационные данные.</sub>

### Скан в процессе

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/site/scan-dark.gif">
  <img src="docs/site/scan-light.gif" alt="Статус скана: хорёк копает, а шаги отмечаются один за другим" width="860">
</picture>

Первый скан запускается сам, потом раз в сутки или по кнопке **Scan now**. На сервере он обычно занимает минуты. Дольше бывает, если образов много или это ноутбук с большой домашней папкой: поиск в приложениях и поиск в контейнерах остановятся через 20 минут каждый, чтение образов через два часа. Каждый образ читается только один раз. С systemd агент берёт не больше пятой части одного ядра.

## Как устроено

```mermaid
flowchart LR
  A1[Агент<br>сервер Linux] -->|отчёт раз в 5 минут| D
  A2[Агент<br>сервер Windows] -->|отчёт раз в 5 минут| D
  D[Дашборд RootFerret<br>Docker] --> N[Telegram, Slack,<br>почта, webhook]
  F[OSV.dev, Arch, Microsoft, CISA<br>базы CVE] --> D
  D -.->|только по кнопке| L[Нейронка]
```

Дашборд стоит на одной машине. Агенты подключаются **к нему** сами, поэтому на серверах не нужно открывать порты. Дашборд может попросить агента запустить сканирование и выбрать, какие проверки включены. Передать команды или пути он не может.

## Развёртывание

### 1. Дашборд

Нужен Docker с Compose v2.

```bash
git clone https://github.com/BassarOchka/rootferret.git && cd rootferret
```

**HTTP: для доверенной сети или за вашим прокси**

```bash
docker compose up -d --build
```

Откройте `http://ХОСТ:8081`. Порт и другие параметры: [`.env.example`](.env.example).

**HTTPS с автоматическими сертификатами**

```bash
cd deploy/https
cp .env.example .env      # укажите DOMAIN и TLS
docker compose up -d --build
```

Откройте `https://DOMAIN`. Для внутренней сети без публичного домена поставьте `TLS=internal`.

> [!IMPORTANT]
> Первая страница спросит код установки, чтобы администратора могли создать только вы. Код покажет `docker compose logs dashboard`.

### 2. Агенты

В дашборде нажмите **Add server** выберите политику и скопируйте команду. У каждого сервера свой токен.

Готовые агенты лежат прямо в репозитории, в `agent/dist`. Собрать их самому: `./agent/build.sh` (нужен Go 1.25+).

**Linux**, amd64 и arm64, systemd или OpenRC:

```bash
git clone https://github.com/BassarOchka/rootferret.git && cd rootferret/agent
sudo ./install.sh https://ДАШБОРД ТОКЕН
```

**Windows**, в PowerShell от имени администратора:

```powershell
git clone https://github.com/BassarOchka/rootferret.git ; cd rootferret\agent
powershell -ExecutionPolicy Bypass -File .\install.ps1 -ServerUrl https://ДАШБОРД -Token ТОКЕН
```

Для поиска вирусов на Linux нужен ClamAV, например `sudo apt install clamav`. Демон не нужен. С systemd проверка идёт раз в сутки отдельной службой `rootferret-clamav`: не больше четверти ядра и 2 ГБ памяти. Изменить лимиты: `sudo systemctl edit rootferret-clamav`. Если свободной памяти мало, проверка пропускается. На Alpine (OpenRC) эти лимиты не действуют.

Установщик сам проверяет связь и в конце пишет `CONNECTED` или причину ошибки. Повторить проверку:

```bash
sudo /usr/local/bin/rootferret-agent -check
```

### Сетевые доступы

| Откуда | Куда | Зачем |
|---|---|---|
| Агенты | дашборд, 8081 или 443 | отчёты |
| Дашборд | `api.osv.dev`, `security.archlinux.org`, `api.msrc.microsoft.com`, `www.cisa.gov`, `raw.githubusercontent.com` | базы CVE |
| Дашборд | ваши каналы алертов и нейронка | только если настроены |

### Обновление, бэкап, удаление

```bash
git pull && docker compose up -d --build                                   # обновить дашборд, всегда первым

docker compose exec -T dashboard node backup.mjs > rootferret-backup.db          # база, без остановки
docker compose exec -T dashboard cat /key/secret.key > rootferret-secret.key     # ключ: храните отдельно от базы

sudo ./install.sh uninstall                                                # удалить агент
```

Чтобы обновить агент, выполните на сервере в папке `rootferret/agent`. Адрес и токен возьмутся из текущих настроек:

```bash
git pull
sudo sh -c './install.sh "$(sed -n "s/^ *server_url *= *//p" /etc/rootferret/agent.conf)" "$(sed -n "s/^ROOTFERRET_ENROLL_TOKEN=//p" /etc/rootferret/agent.env)"'
```

Сохранённые ключи API и пароли зашифрованы этим ключом, поэтому одна база их не раскроет. Для восстановления нужны оба файла:

```bash
docker compose down
docker run --rm -i -u root --entrypoint sh -v rootferret_data:/data rootferret:local -c \
  'rm -f /data/rootferret.db*; cat > /data/rootferret.db; chown -R nextjs:nodejs /data' < rootferret-backup.db
docker run --rm -i -u root --entrypoint sh -v rootferret_key:/key rootferret:local -c \
  'cat > /key/secret.key; chown -R nextjs:nodejs /key' < rootferret-secret.key
docker compose up -d
```

Повторный запуск `install.sh` меняет адрес и токен, остальные настройки сохраняются.

<details>
<summary><b>Переезд с update-guard 0.2</b></summary>

RootFerret: новое имя update-guard. Остановите старый дашборд, скопируйте данные и запустите новый:

```bash
(cd /путь/к/старому/web && docker compose down)
docker compose build
docker volume create rootferret_data
docker run --rm -u root --entrypoint cp -v web_update-guard-data:/from:ro -v rootferret_data:/to rootferret:local -a /from/. /to/
docker compose up -d
```

Compose может предупредить, что том создан не им, это нормально. Токены остаются рабочими, данные импортируются при первом запуске. Старые агенты продолжат слать отчёты, а новый `install.sh` заменит их и заберёт настройки.

</details>

## Поддерживаемые системы

| Система | Пакеты и проверки | Источник CVE |
|---|:-:|---|
| Debian, Ubuntu, RHEL, Rocky, AlmaLinux, SLES, openSUSE, Alpine | да | [OSV.dev](https://osv.dev) |
| Arch Linux | да | [трекер Arch](https://security.archlinux.org) |
| Windows Server, Windows 10 / 11 | да | Microsoft MSRC: сама Windows, 12 месяцев |
| Fedora, CentOS Stream, Oracle Linux, Amazon Linux | да | пока нет, дашборд так и пишет |

Приложения ищутся в `/opt`, `/srv`, `/var/www`, `/app`, `/home`, `/root` и `/usr/local` (`app_paths` в настройках агента). Чтобы читать контейнеры на базе RPM на хосте без RPM, поставьте туда утилиту `rpm`.

Проверить из своей сети, что все базы CVE отвечают и ловят заведомо уязвимые версии:

```bash
docker run --rm -v "$PWD/web:/app:ro" -w /app node:26-alpine npm run test:live
```

## Настройка

- **Дашборд:** всё на странице Settings. Укажите там адрес самого дашборда, и в алертах появятся ссылки.
- **Политики:** у каждой из восьми проверок режим `auto`, `on` или `off`. Агенты подхватывают изменения за полминуты. Список пакетов и их CVE включены всегда.
- **На самом сервере:** `modules_off = images,antivirus` в `agent.conf` отключает проверки, что бы ни говорила политика, а `policy = local` заставляет не слушать дашборд. И то и другое видно в дашборде.
- **Агент:** `/etc/rootferret/agent.conf`, в Windows `C:\ProgramData\rootferret\agent.conf`. Пути сканирования, веб-логи, файлы под наблюдением, интервалы. Все параметры описаны в [примере](agent/dist/agent.conf.example).
- **На ноутбуке** игры и программы из домашней папки дают много CVE. Строка `app_paths = /opt,/srv,/usr/local` исключит домашние папки.
- **Внешний вид:** название в `web/lib/brand.ts`, цвета в `web/app/globals.css`.

## Что важно знать

- Проверки эвристические. Если находок нет, это не доказывает, что сервер чист.
- Данные хранятся в одной базе SQLite: рассчитано на один дашборд и до нескольких сотен серверов. Шифрование сохранённых ключей защищает бэкапы и копии базы, но не хост, который уже взломан.
- Образы проверяются на серверах, где они лежат, а не в реестре. Каждый один раз распаковывается во временную папку, по одному, поэтому нужно свободное место на диске. Про образы со слоями zstd дашборд напишет, что прочитать их не удалось. Сторонние программы Windows видны в списке, но с CVE не сверяются.
- RootFerret замечает попытки SQL-инъекций, но не ищет дыры в ваших приложениях.

## Лицензия

Код открыт для чтения под [PolyForm Internal Use License 1.0.0](LICENSE). Это не open source.

| Можно | Нельзя |
|---|---|
| бесплатно пользоваться самому и внутри своей компании | распространять, продавать и публиковать, даже с изменениями |
| менять под свои внутренние нужды | предлагать другим как свой продукт или сервис |

Обо всём остальном договаривайтесь с правообладателем. У сторонних компонентов [свои лицензии](THIRD_PARTY.md). Юридическую силу имеет английский текст в `LICENSE`.
