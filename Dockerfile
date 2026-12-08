#Mod園 Dockerfile для RED TEAM PLATFORM
# Сбалансированный образ для Raspberry Pi (ARM64) и x86_64
# Выполняет сборку всех модулей и создает unified CLI

FROM python:3.10-slim-bullseye AS base

# Переменные окружения
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PIP_NO_CACHE_DIR=1
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
ENV DEBIAN_FRONTEND=noninteractive

# Установка системных зависимостей
RUN apt-get update && apt-get install -y --no-install-recommends \
    # Основные инструменты
    build-essential \
    libssl-dev \
    libffi-dev \
    git \
    curl \
    wget \
    vim \
    nano \
    htop \
    lsof \
    net-tools \
    iproute2 \
    nc \
    nmap \
    wireshark-cli \
    gcc \
    # Для работы с архивами
    unzip \
    tar \
    gzip \
    # exfat для USB дисков
    exfat-fuse \
    exfat-utils \
    # Дополнительные утилиты
    dnsutils \
    tcpdump \
    iptables \
    && rm -rf /var/lib/apt/lists/* \
    # Очистка
    && apt-get clean \
    # Удаление лишних файлов
    && find /usr -name "*.pyc" -delete \
    && find /usr -name "__pycache__" -type d -delete

# Создание виртуального окружения
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH

# Копирование кода проекта
WORKDIR /redteam
COPY . /redteam/

# Установливание зависимостей из requirements файлов
# ALL_IN_ONE
COPY requirements.txt ALL_IN_ONE/requirements.txt requirements-cached.txt || true
RUN pip install --no-cache-dir -r ALL_IN_ONE/requirements.txt || pip install --no-cache-dir -r ALL_IN_ONE/requirements.txt

# STRIX-RUS
RUN pip install --no-cache-dir -r strix-rus/requirements.txt || pip install --no-cache-dir -r strix-rus/requirements.txt

# AEGIS-DEVIN-RUS
RUN pip install --no-cache-dir -r aegis-devin-rus/requirements.txt || pip install --no-cache-dir -r aegis-devin-rus/requirements.txt

# CAIRUS
RUN pip install --no-cache-dir -r cairus/requirements.txt || pip install --no-cache-dir -r cairus/requirements.txt

# ZIMZILLA
RUN pip install --no-cache-dir -r ZimZilla/requirements.txt || pip install --no-cache-dir -r ZimZilla/requirements.txt

# OPENOSINT
RUN pip install --no-cache-dir -r OSINT/OpenOSINT/requirements.txt || pip install --no-cache-dir -r OSINT/OpenOSINT/requirements.txt

# Установка самого проекта как pалиттической (editable)
RUN pip install --no-cache-dir -e . || pip install --no-cache-dir -e .

# Создание скрипта entrypoint
RUN cat > /entrypoint.sh << 'EOF'
#!/bin/bash
set -e
echo "=== RED TEAM PLATFORM STARTUP ==="
echo "Date: $(date)"
echo "User: $(whoami)"
echo "Directory: $(pwd)"
echo "Python: $(python --version)"
echo "Docker: $(docker --version 2>/dev/null || echo 'N/A')"
echo "Board type: $(cat /proc/cpuinfo 2>/dev/null | head -20 || echo 'Unknown')"
echo "Memory: $(free -h 2>/dev/null || echo 'N/A')"
echo "Disk: $(df -h / 2>/dev/null || echo 'N/A')"
echo "================================="

# Проверка смонтированного диска
if mount | grep -q "/disk/usb01"; then
    echo "✅ USB диск смонтирован: /disk/usb01"
else
    echo "⚠ USB диск (/disk/usb01) не смонтирован"
fi

# Если есть аргументы, выполняем их
if [ "$#" -gt 0 ]; then
    echo "Автозапуск команды: $@"
    exec "$@"
else
    echo "Контейнер запущен. Используйте 'redteam' для CLI."
fi
EOF

RUN chmod +x /entrypoint.sh

# Entry point
ENTRYPOINT ["/entrypoint.sh"]

# Принудительная установка основных инструментов безопасности
RUN pip install --no-cache-dir \
    pyyaml \
    click \
    python-dotenv \
    requests \
    beautifulsoup4 \
    lxml \
    scapy \
    paramiko \
    cryptography \
    pwntools \
    terminaltables \
    colorama \
    tabulate \
    struct \
    hjson \
    python-dateutil

# Создаем директорию для логов
RUN mkdir -p /redteam/logs

# Метка
LABEL maintainer="Red Team Team"
LABEL version="1.0.0"
LABEL description="Unified Red Team Platform for Raspberry Pi + Kali Linux"

# Проверка наличия команд при запуске
CMD ["redteam", "status"]
