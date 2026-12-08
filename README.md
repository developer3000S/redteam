# 🛡️ RED TEAM PLATFORM - Единая платформа информационной безопасности уровня "Красная Команда"

![Platforms](https://img.shields.io/badge/Platform-Raspberry%20Pi%20%7C%20Kali%20Linux-blue)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Version](https://img.shields.io/badge/Version-1.0.0-purple)
![Language](https://img.shields.io/badge/Language-RUS|ENG-orange)

**Единый контроллер автономного пентестинга, разведки и управления уязвимостями для Raspberry Pi + Kali Linux**

## 🔥 Краткий обзор

`redteam-platform` - это консолидированная платформа класса Red Team, объединяющая более 10 профессиональных проектов информационной безопасности в единый, легко развертываемый инструмент для авторизованного тестирования на проникновение, сбора разведданных, автоматизации атак и управления уязвимостями.

Проект разработан с учетом ограничения ресурсов Raspberry Pi и совместимости с Kali Linux ARM.

## 📁 Структура проекта

```
redteam-platform/
├── config/               # Главная конфигурация и политики
│   ├── config.yaml      # Основные настройки
│   ├── out_of_scope.yaml.example  # Пример исключений
│   └── egress_allowlist.yaml.example  # Whitelist DNS
├── cli/                 # Единый CLI интерфейс
│   └── redteam.py      # Основной скрипт
├── core/                # Общее ядро и утилиты
├── recon/               # Разведка и OSINT
│   ├── OpenOSINT/       # Агент OSINT (19 инструментов)
│   └── Reize/          # Платформа киберразведки
├── offensive/           # Офенсивные инструменты
│   └── ALL_IN_ONE/      # Набор атакующих скриптов
├── post-exploitation/   # Пост-эксплуатация и криминалистика
├── c2-agent/            # Автономные ИИ-агенты
│   ├── strix-rus/       # Strix - автономный пентестер
│   ├── aegis-devin-rus/ # Aegis - автономный пентестинг
│   ├── cai-rus/         # CAI - кибербезопасностная ИИ-система
│   ├── ClawFast-/       # ClawFast - агент пентеста
│   └── cybersentinel-ai/# CyberSentinel AI
├── vuln-mgmt/           # Управление уязвимостями
│   ├── vulnpilot-ai/    # Orchestrator сканеров уязвимостей
│   └── arguswatch-ai/   # Платформа угроз
├── intel/               # Разведка угроз
├── infra/               # Инфраструктура и sandbox
│   └── ARTEX/           # Autonomous penetration testing
├── agent-tools/         # Автономные инструменты
│   └── ZimZilla/        # Агент кодинга в терминале
├── docs/                # Документация
└── docker-compose.yml   # Стек Docker контейнеров
```

## 🚀 Особенности

### 🎯 Основная функциональность

- **Единый CLI** - Интерфейс `redteam` для управления всеми модулями
- **Автономные ИИ-агенты** - Strix, Aegis, CAI, ClawFast, CyberSentinel
- **Офенсивные инструменты** - 269+ CLI-инструментов Kali Linux
- **Разведка и OSINT** - OpenOSINT, Reize, ALL_IN_ONE Recon
- **Управление уязвимостями** - VulnPilot, ArgusWatch
- **Контроль еgress** - DNS-белые списки (ARTEX egress-guard)
- **Этика и авторизация** - Политики in-scope/out-of-scope

### 🔧 Технические возможности

- **Популярные инструменты**: Nmap, Wireshark, Metasploit, Burp Suite, SQLMap, John, Hydra, Aircrack-ng
- **Интеграции**: Kubernetes, Docker, Jenkins, GitLab, Jira
- **Форматы отчетов**: PDF, HTML, Markdown, JSON
- **Привязка к MITRE ATT&CK**: 706 техник автоматически
- **Режим Raspberry Pi**: Оптимизация под ARM, low-resource режим

## 📋 Требования

### Аппаратные

- **Минимум**: Raspberry Pi 4 (4GB RAM), 32GB SD-карты
- **Рекомендуется**: Raspberry Pi 5 (8GB RAM), 64GB NVMe SSD
- **CPU**: ARM64 (aarch64)
- **Хранилище**: 20GB свободное место (плюс внешний USB диск)

### Программные

- **ОС**: Kali Linux for ARM/Raspberry Pi
- **Python**: 3.10+
- **Docker**: 20.10+ (опционально)
- **exfatprogs**: Для работы с USB диск
- **Git**: Для клонирования репозитория

## 🛠️ Установка

### Быстрая установка (онлайн)

```bash
# 1. Клонируйте репозиторий
git clone https://github.com/user/soft/redteam-platform.git
cd redteam-platform

# 2. Запустите инсталлятор
sudo ./install.sh

# 3. Активируйте виртуальное окружение
source /root/.virtual_envs/redteam/bin/activate

# 4. Проверьте версию
redteam --version
```

### Установка безroot (локальный пользователь)

```bash
# 1. Создать локальный venv
python3 -m venv ~/.redteam_venv
source ~/.redteam_venv/bin/activate

# 2. Установить зависимости
pip install -e .

# 3. Настроить конфиги
cp config/config.yaml ~/.redteam/config/
nano ~/.redteam/config/config.yaml
```

### Установка через Docker

```bash
# 1. Построить образы
docker-compose build --no-cache

# 2. Запустить стек
docker-compose up -d

# 3. Подключиться к CLI контейнеру
docker-compose exec cli bash
```

## 🎮 Использование

### Базовые команды

```bash
# Показать статус системы
redteam status

# Запустить разведку
redteam recon --target 192.168.1.0/24 --mode fast

# Запустить атаку (C2 агент)
redteam attack --target example.com --profile aggressive

# Запустить автономного пентестера
redteam agent run strix --scope in --priority high

# Запустить сканирование уязвимостей
redteam vuln --scanner vulnpilot --target 10.0.0.0/8

# Сгенерировать отчет
redteam report --format pdf --include-mitre

# Очистка
redteam clean --temp --evidence
```

### Конфигурация

```bash
# Изменить конфигурацию
nano config/config.yaml

# Пример: Настройка области действия
network_scope:
  target_networks:
    - "192.168.1.0/24"
    - "10.0.0.0/8"
  
  exclude_subnets:
    - "192.168.1.100/32"  # Запрет на атаку отдельных адресов

# Режимы работы
profiles:
  arm_mini:  # Для Raspberry Pi (основной)
    resource_usage: low
    parallel_threads: 2
  
  arm_full:  # Расширенный
    resource_usage: high
    parallel_threads: 4
```

### Управление автономными агентами

```bash
# Показ доступных агентов
redteam agent list

# Запуск Strix
redteam agent run strix \
  --scope "in-scope.example.com" \
  --priority high \
  --report-format pdf

# Остановка агента
redteam agent stop strix

# История агента
redteam agent history strix
```

## 🗂️ Файловая система и хранилище

### Точки монтирования

- `/disk/usb01` - Внешний USB диск (для доказательств и отчетов)
- `/home/userwxads/.redteam` - Локальные конфиги и данные
- `/tmp/redteam` - Временные файлы

### Регулярное обслуживание

```bash
# Очистка старых логов (старше 30 дней)
sudo find /disk/usb01/logs -mtime +30 -delete

# Проверка дискового пространства
df -h /disk/usb01

# Монтирование внешнего диска (если не auto-mounted)
sudo mount /disk/usb01

# Проверка UUID диска
lsblk -f | grep sda
```

## 📚 Модули платформы

| Модуль | Описание | Инструменты |
|--------|----------|-------------|
| **RECON** | Сбор информации и OSINT | OpenOSINT (19 инструментов), Reize |
| **OFFENSIVE** | Ofensивные инструменты | ALL_IN_ONE (все атаки) |
| **POST-EXPLOITATION** | Следы и криминалистика | Aegis forensic tools |
| **AI AGENTS** | Автономные ИИ-агенты | Strix, Aegis, CAI, ClawFast |
| **CLI** | Единый CLI интерфейс | redteam.py |
| **VULN-MANAGMENT** | Управление уязвимостями | VulnPilot, ArgusWatch |
| **INTEL** | Разведка угроз | CSV CVE database |
| **INFRA** | Инфраструктура | ARTEX, egress-guard, sandbox |
| **AGENT-TOOLS** | Автономный код-агент | ZimZilla |

## 🔒 Безопасность и этика

### Границы действия (Scope)

```yaml
# config/config.yaml
out_of_scope:
  enabled: true
  dangerous_targets:
    - "*bank*"
    - "*911*"
    - "*/government*"
  forbidden_tools:
    - "ddos_attack"
    - "phishing_template"
    - "payload_remotely_download"
```

### Контроль исходящего трафика (Egress)

```yaml
egress_allowlist:
  enabled: true
  dns_lookup:
    - "*.in-scope.local"
    - "updates.kali.org"
    - "*.github.com"
  egress_guard_mode: "strict"
```

### Архитектура доказательств

Каждая операция автоматически сохраняет:
- Логи действий
- Сэкриншоты
- Конфигурацию сессии
- Выводы инструментов
- Привязку к MITRE ATT&CK техникам

## 📈 Проекты разработки

- [ ] **Q1 2025**: Интеграция с ордунатором (Orchestrator)
- [ ] **Q2 2025**: Веб-интерфейс для мониторинга
- [ ] **Q3 2025**: Платформа для командной работы
- [ ] **Q4 2025**: Автоматическое создание условий для атаки

## 🤝 Вклад в проект

Проект открыт для контрибуций. Пожалуйста, пропустите:

1. `Fork` репозитория
2. `git clone <fork_url>`
3. `git checkout -b feature-branch`
4. `git add .`
5. `git commit -m "Description"`
6. `git push origin feature-branch`
7. Создайте Pull Request

## 📄 Лицензия

Данный проект распространяется под лицензией **MIT**. Смотрите файл `LICENSE` для деталей.

## 📞 Контакты

- **GitHub**: [github.com/user/soft](https://github.com/user/soft)
- **Discord**: Канал `#redteam-platform`
- **Email**: специально запрошенной формы

## 🏷️ Ключевые слова

`redteam` `пентест` `безопасность` `кибербезопасность` `autonomous` `ai` `raspberry` `kali` `arm64` `offensive` `recon` `osint` `vulnerability` `mitre` `attack` `c2` `cncs` `agent` `automation` `security` `ethics` `compliance` `approval` `scope` `out_of_scope` `egress` `stealth` `stealthy` `cover_x` `trail` `receipts`

---

© 2025 Red Team Platform. Все права защищены. Разработано с соблюдением этических принципов информационной безопасности.

[Вернуться к содержимому](#-red-team-platform-единая-платформа-информационной-безопасности-уровня-красная-команда)
