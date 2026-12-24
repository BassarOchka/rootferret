<div align="center">

<img src="web/app/icon.svg" width="112" alt="Логотип RootFerret: хорёк в тёмной маске">

# RootFerret

**Выкапывает CVE, руткиты и вирусы на ваших серверах.**

Ставится у себя. Один дашборд, маленький агент на каждом сервере, Linux и Windows.

[English](README.md) · [Развёртывание](#развёртывание) · [Безопасность](SECURITY.md) · [История версий](CHANGELOG.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/servers-dark.png">
  <img src="docs/servers-light.png" alt="Список серверов по проектам с открытыми CVE и результатами проверок" width="860">
</picture>

</div>

## Что умеет

- **CVE:** сверяет пакеты с бюллетенями самих дистрибутивов и показывает, в какой версии исправлено. Первыми идут те, что [уже используют в реальных атаках](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Уязвимость можно принять или игнорировать с заметкой.
- **Приложения и контейнеры:** то же самое для зависимостей npm, PyPI, Go, Java, PHP, Ruby, Rust и .NET и для всего, что внутри запущенных контейнеров Docker, Podman и Kubernetes.
- **Руткиты:** скрытые процессы, подгружаемые библиотеки, неподписанные модули ядра, бесхозные setuid-файлы, закрепление через WMI и Winlogon в Windows.
- **Вирусы:** ClamAV или Microsoft Defender, веб-шеллы, процессы из временных папок и из памяти.
- **SQL-инъекции:** попытки атак в логах nginx, Apache, Caddy и IIS.
- **Изменения и доступ:** правки критичных конфигов, лишние root-учётки, пустые пароли, слабые настройки SSH и RDP, открытые порты.
- **Доказательства, а не просто красная лампочка:** у каждой находки есть точные пути и команды для ручной проверки.
- **Разбор нейронкой, по желанию:** OpenRouter, OpenAI, Anthropic или локальная модель объяснит, что чинить первым. Пока вы не нажали кнопку, ничего не отправляется.
- **Алерты:** Telegram, Slack, почта, webhook.
- **Командная работа:** локальные учётки, Active Directory / LDAP, роли админа и наблюдателя, папки, prod / staging / dev.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/server-dark.png">
  <img src="docs/server-light.png" alt="Страница сервера: проверки с путями и командами" width="860">
</picture>

<sub>На скриншотах демонстрационные данные.</sub>

## Как устроено

```mermaid
flowchart LR
  A1[Агент<br>сервер Linux] -->|отчёт раз в 5 минут| D
  A2[Агент<br>сервер Windows] -->|отчёт раз в 5 минут| D
  D[Дашборд RootFerret<br>Docker] --> N[Telegram, Slack,<br>почта, webhook]
  F[OSV.dev, Arch, Microsoft, CISA<br>базы CVE] --> D
  D -.->|только по кнопке| L[Нейронка]
```

Дашборд стоит на одной машине. Агенты подключаются **к нему** сами, поэтому на серверах не нужно открывать порты. Дашборд может попросить агента только об одном: запустить сканирование. Выполнять команды на серверах он не может.

## Развёртывание

### 1. Дашборд

Нужен Docker с Compose v2.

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
> Создайте администратора сразу после первого запуска. До этого его может создать любой, кому доступна страница.

### 2. Агенты

В дашборде нажмите **Add server** и скопируйте команду. У каждого сервера свой токен.

Архив с агентом берите в Releases или соберите сами: `./scripts/package-agent.sh` (нужны Go 1.25+ и zip).

**Linux**, amd64 и arm64, systemd или OpenRC:

```bash
tar xzf rootferret-agent-linux.tar.gz && cd rootferret-agent
sudo ./install.sh https://ДАШБОРД ТОКЕН
```

**Windows**, в PowerShell от имени администратора:

```powershell
Expand-Archive rootferret-agent-windows.zip . ; cd rootferret-agent
powershell -ExecutionPolicy Bypass -File .\install.ps1 -ServerUrl https://ДАШБОРД -Token ТОКЕН
```

Для поиска вирусов на Linux нужен демон ClamAV, например `sudo apt install clamav-daemon clamdscan`.

**Отчёт не появился?** Эта команда отправит его сразу и покажет причину ошибки:

```bash
sudo /usr/local/bin/rootferret-agent -once
```

### Сетевые доступы

| Откуда | Куда | Зачем |
|---|---|---|
| Агенты | дашборд, 8081 или 443 | отчёты |
| Дашборд | `api.osv.dev`, `security.archlinux.org`, `api.msrc.microsoft.com`, `www.cisa.gov` | базы CVE |
| Дашборд | ваши каналы алертов и нейронка | только если настроены |

### Обновление, бэкап, удаление

```bash
git pull && docker compose up -d --build                                   # обновить

docker run --rm --entrypoint tar -v rootferret_data:/data:ro \
  rootferret:local -C /data -cz . > rootferret-backup.tgz                  # бэкап (внутри секреты)

sudo ./install.sh uninstall                                                # удалить агент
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

Compose может предупредить, что том создан не им, это нормально. Токены остаются рабочими. Старые агенты продолжат слать отчёты, а новый `install.sh` заменит их и заберёт настройки.

</details>

## Поддерживаемые системы

| Система | Пакеты и проверки | Источник CVE |
|---|:-:|---|
| Debian, Ubuntu, RHEL, Rocky, AlmaLinux, SLES, openSUSE, Alpine | ✅ | [OSV.dev](https://osv.dev) |
| Arch Linux | ✅ | [трекер Arch](https://security.archlinux.org) |
| Windows Server, Windows 10 / 11 | ✅ | Microsoft MSRC: сама Windows, 12 месяцев |
| Fedora, CentOS Stream, Oracle Linux, Amazon Linux | ✅ | пока нет, дашборд так и пишет |

Приложения ищутся в `/opt`, `/srv`, `/var/www`, `/app`, `/home`, `/root` и `/usr/local` (`app_paths` в настройках агента). Чтобы читать контейнеры на базе RPM на хосте без RPM, поставьте туда утилиту `rpm`.

Проверить из своей сети, что все базы CVE отвечают и ловят заведомо уязвимые версии:

```bash
docker run --rm -v "$PWD/web:/app:ro" -w /app node:26-alpine npm run test:live
```

## Настройка

- **Дашборд:** всё на странице Settings.
- **Агент:** `/etc/rootferret/agent.conf`, в Windows `C:\ProgramData\rootferret\agent.conf`. Пути сканирования, веб-логи, файлы под наблюдением, интервалы. Все параметры описаны в [примере](agent/dist/agent.conf.example).
- **Внешний вид:** название в `web/lib/brand.ts`, цвета в `web/app/globals.css`.

## Что важно знать

- Проверки эвристические. Если находок нет, это не доказывает, что сервер чист.
- Данные хранятся в одном JSON-файле: рассчитано на один дашборд и до нескольких сотен серверов. Ключи API в нём не зашифрованы, берегите том Docker и его бэкапы.
- Проверяются только запущенные контейнеры, а не образы в реестре. Сторонние программы Windows видны в списке, но с CVE не сверяются.
- RootFerret замечает попытки SQL-инъекций, но не ищет дыры в ваших приложениях.

## Лицензия

Код открыт для чтения под [PolyForm Internal Use License 1.0.0](LICENSE). Это не open source.

| Можно | Нельзя |
|---|---|
| бесплатно пользоваться самому и внутри своей компании | распространять, продавать и публиковать, даже с изменениями |
| менять под свои внутренние нужды | предлагать другим как свой продукт или сервис |

Обо всём остальном договаривайтесь с правообладателем. У сторонних компонентов [свои лицензии](THIRD_PARTY.md). Юридическую силу имеет английский текст в `LICENSE`.
