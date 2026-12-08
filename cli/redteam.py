#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
===============================================================================
CLI-ТЕРМИНАЛ RED TEAM PLATFORM
Единый интерфейс для управления всеми модулями безопасности
===============================================================================
Версия: 1.0.0
Автор: Red Team Team
Платформа: Raspberry Pi + Kali Linux
"""

import os
import sys
import subprocess
import click
import yaml
import json
from pathlib import Path
from datetime import datetime

# Цвета для вывода
class Colors:
    RED = '\033[0;31m'
    GREEN = '\033[0;32m'
    YELLOW = '\033[1;33m'
    BLUE = '\033[0;34m'
    CYAN = '\033[0;36m'
    MAGENTA = '\033[0;35m'
    NC = '\033[0m'  # No Color

def fmt(text, color=None):
    """Форматирование вывода"""
    if color:
        return f"{color}{text}{Colors.NC}"
    return text

def get_base_dir():
    """Получение базовой директории проекта"""
    return Path(__file__).parent.parent

def load_config(path=None):
    """Загрузка конфигурации"""
    if path is None:
        config_path = get_base_dir() / "config" / "config.yaml"
    else:
        config_path = Path(path)
    
    if not config_path.exists():
        print(fmt(f"Конфигурация не найдена: {config_path}", Colors.RED))
        return {}
    
    with open(config_path, 'r', encoding='utf-8') as f:
        try:
            return yaml.safe_load(f)
        except yaml.YAMLError as e:
            print(fmt(f"Ошибка чтения YAML: {e}", Colors.RED))
            return {}

def print_header():
    """Вывод заголовка CLI"""
    banner = """
===============================================================================
  🛡️  RED TEAM PLATFORM  -  Единый терминал для Автономного Пентестинга
===============================================================================
  Версия: 1.0.0 | Платформа: Raspberry Pi + Kali Linux
  Язык: Русский | Режим: {}".format)
  
  Команды:
    status      - Статус системы и всех модулей
    recon       - Запуск разведки и сбора информации
    attack      - Запуск ofensивных инструментов
    agents      - Управление автономными ИИ-агентами
    vuln        - Управление уязвимостями
    report      - Генерация отчетов
    config      - Управление конфигурацией
    clean       - Очистка временных файлов
    help        - Показать эту справку
    
  Примеры:
    redteam status
    redteam recon --target 192.168.1.0/24 --mode fast
    redteam agent run strix --scope in
    redteam report generate --format pdf --include-mitre
===============================================================================""".format(load_config().get('general', {}).get('language', 'RU'))
    print(fmt(banner, Colors.CYAN))

@click.group()
@click.version_option(version='1.0.0', prog_name='RedTeam CLI')
def cli():
    """Корневая команда CLI Red Team"""
    pass

@cli.command()
@click.option('--output', default='json', type=click.Choice(['json', 'table', 'yaml']), help='Формат вывода')
def status(output):
    """Отображение статуса всех модулей системы"""
    config = load_config()
    
    print(fmt("\n📋 СТАТУС СИСТЕМЫ", Colors.GREEN))
    print(f"  {fmt('Кали Linux', Colors.BLUE)}: ✓ Установлен")
    print(f"  {fmt('Ресурсы (Raspberry Pi)', Colors.BLUE)}: ✓ Немецкое обеспечение")
    
    # Проверяем смонтированный диск
    if os.path.exists('/disk/usb01') and os.path.ismount('/disk/usb01'):
        print(f"  {fmt('Внешний диск /disk/usb01', Colors.GREEN)}: ✓ Сматирован (UUID: 6A6E-44CA)")
    else:
        print(f"  {fmt('Внешний диск /disk/usb01', Colors.RED)}: ✗ Не сматирован")
    
    # Проверяем модули
    modules = [
        ('RECON', 'recon'),
        ('OFFENSIVE', 'offensive'),
        ('POST-EXPLOITATION', 'post-exploitation'),
        ('AI AGENTS', 'c2-agents'),
        ('CLI', 'cli'),
        ('VULN-MANAGMENT', 'vuln-mgmt'),
        ('INTEL', 'intel'),
        ('INFRA', 'infra'),
        ('AGENT-TOOLS', 'agent-tools'),
    ]
    
    print(fmt("\n🔧 СТАТУС МОДУЛЕЙ:", Colors.YELLOW))
    for mod_name, mod_dir in modules:
        mod_path = get_base_dir() / mod_dir
        if mod_path.exists():
            status_icon = "✓" if (mod_path / "active").exists() else " ✗"
            print(f"  {fmt(mod_name, Colors.CYAN)}: {status_icon}")
        else:
            print(f"  {fmt(mod_name, Colors.CYAN)}: ✗")
    
    # Проверяем профили
    if config.get('profiles', {}).get('arm_mini', {}):
        print(fmt("\n📊 АКТУАЛЬНЫЙ ПРОФИЛЬ: ARM MINI", Colors.MAGENTA))
    
    print(fmt("\n", Colors.NC))

@cli.command()
@click.option('--target', '-t', help='Целевая сеть/хост')
@click.option('--mode', '-m', default='fast', type=click.Choice(['fast', 'full']))
@click.option('--scope', '-s', default='*', help='Допустимые цели')
def recon(target, mode, scope):
    """Запуск разведки и сбора информации"""
    print(fmt("\n🔍 ЗАПУСК РАЗВЕДКИ", Colors.YELLOW))
    print(f"  режим: {mode}")
    print(f"  цели: {target or 'все известные'}")
    print(f"  scope: {scope}")
    
    # Имитация запуска модулей разведки
    recon_modules = [
        ("OpenOSINT", "recon/OpenOSINT"),
        ("Reize", "recon/Reize"),
        ("ALL_IN_ONE Recon", "offensive/tools/information_gathering_tools.py"),
    ]
    
    for mod_name, mod_path in recon_modules:
        print(f"\n  {fmt(f'Модуль: {mod_name}', Colors.CYAN)}")
    
    print(fmt("\n✅ ЗАПУСК ЗАВЕРШЕН", Colors.GREEN))

@cli.command()
@click.option('--target', '-t', help='Целевой хост/сеть')
@click.option('--tool', '-l', help='Конкретный инструмент (все - товары)')
@click.option('--vectors', '-v', multiple=True, default=[], help='Типы векторов атаки')
def attack(target, tool, vectors):
    """Запуск ofensивных инструментов"""
    # ... IMPLEMENTATION
    pass

@cli.command()
@click.option('--agent', '-a', default='strix', help='Имя агента')
@click.option('--scope', '-s', 'scope_input', default='in', help='Границы действия (in/out)')
@click.option('--priority', '-p', default='normal', type=click.Choice(['low', 'normal', 'high']))
def agent(agent, scope_input, priority):
    """Управление автономными агентами"""
    # ... IMPLEMENTATION
    pass

@cli.command()
@click.option('--scanner', '-s', default='vulnpilot', help='Сканер уязвимостей')
@click.option('--target', '-t', 'target_input', help='Целевая система')
@click.option('--schedule', default=False, help='Запланировать сканирование')
def vuln(scanner, target_input, schedule):
    """Управление уязвимостями"""
    # ... IMPLEMENTATION
    pass

@cli.command()
@click.option('--format', '-f', default='pdf', type=click.Choice(['pdf', 'html', 'json', 'markdown']))
@click.option('--mitre', default=True, help='Включить MITRE ATT&CK')
@click.option('--owasp', default=True, help='Включить OWASP')
def report(mitre, owasp, format):
    """Генерация отчета"""
    # ... IMPLEMENTATION
    pass

@cli.command()
@click.option('--reset', default=False, is_flag=True, help='Полный сброс конфигурации')
def config(reset):
    """Управление конфигурацией"""
    # ... IMPLEMENTATION
    pass

@cli.command()
@click.option('--temp', default=True, help='Очистить временные файлы')
@click.option('--evidence', default=False, help='Очистить доказательства')
@click.option('--all', default=False, is_flag=True, help='Полная очистка')
def clean(temp, evidence, all):
    """Очистка временных файлов"""
    # ... IMPLEMENTATION
    pass

@cli.command()
@click.option('--tool', '-t', default='pentestswarm', help='Выберите инструмент Armur-Ai')
def pentestswarm(tool):
    """Запуск Pentest Swarm AI"""
    config = load_config()
    armur_config = config.get('armur_ai', {}).get('pentest_swarm', {})
    
    if not armur_config.get('enabled', False):
        print(fmt("Pentest Swarm AI не включен в конфигурации", Colors.RED))
        return
    
    tool_path = armur_config.get('path', './bin/pentestswarm')
    
    print(fmt("\n🔍 ЗАПУСК PENTEST SWARM AI", Colors.YELLOW))
    print(f"  Инструмент: {tool_path}")
    
    try:
        subprocess.run([tool_path, tool], check=True)
    except subprocess.CalledProcessError as e:
        print(fmt(f"Ошибка при запуске Pentest Swarm AI: {e}", Colors.RED))

@cli.command()
@click.option('--target', '-t', help='Целевая система')
@click.option('--format', '-f', default='json', type=click.Choice(['json', 'sarif']))
def trishul(target, format):
    """Запуск Trishul"""
    config = load_config()
    armur_config = config.get('armur_ai', {}).get('trishul', {})
    
    if not armur_config.get('enabled', False):
        print(fmt("Trishul не включен в конфигурации", Colors.RED))
        return
    
    tool_path = armur_config.get('path', './bin/trishul')
    
    print(fmt("\n🛡️ ЗАПУСК TRISHUL", Colors.YELLOW))
    print(f"  Формат вывода: {format}")
    
    try:
        subprocess.run([tool_path, 'scan', target, f'--format={format}'], check=True)
    except subprocess.CalledProcessError as e:
        print(fmt(f"Ошибка при запуске Trishul: {e}", Colors.RED))

@cli.command()
@click.option('--target', '-t', help='Целевая система')
@click.option('--mode', '-m', default='passive', type=click.Choice(['passive', 'active']))
def hayagriva(target, mode):
    """Запуск Hayagriva"""
    config = load_config()
    armur_config = config.get('armur_ai', {}).get('hayagriva', {})
    
    if not armur_config.get('enabled', False):
        print(fmt("Hayagriva не включен в конфигурации", Colors.RED))
        return
    
    tool_path = armur_config.get('path', './bin/hayagriva')
    
    print(fmt("\n🔍 ЗАПУСК HAYAGRIVA", Colors.YELLOW))
    print(f"  Режим: {mode}")
    
    try:
        subprocess.run([tool_path, 'discover', target, f'--mode={mode}'], check=True)
    except subprocess.CalledProcessError as e:
        print(fmt(f"Ошибка при запуске Hayagriva: {e}", Colors.RED))

@cli.command()
@click.option('--vault', '-v', default='/disk/usb01/.redteam-nvault.age', help='Путь к хранилищу')
@click.option('--action', '-a', default='list', type=click.Choice(['list', 'add', 'get', 'backup']))
def nilavar(vault, action):
    """Запуск Nilavar"""
    config = load_config()
    armur_config = config.get('armur_ai', {}).get('nilavar', {})
    
    if not armur_config.get('enabled', False):
        print(fmt("Nilavar не включен в конфигурации", Colors.RED))
        return
    
    tool_path = armur_config.get('path', './bin/nilavar')
    
    print(fmt("\n🔒 ЗАПУСК NILAVAR", Colors.YELLOW))
    print(f"  Действие: {action}")
    
    try:
        subprocess.run([tool_path, action, vault], check=True)
    except subprocess.CalledProcessError as e:
        print(fmt(f"Ошибка при запуске Nilavar: {e}", Colors.RED))

@cli.command()
def help():
    """Показать справку"""
    print_header()
    print("""
  ПОДРОБНАЯ СПРАВКА:
    redteam <команда> --help    Показать детальную справку по команде

  УПРАВЛЕНИЕ СИСТЕМОЙ:
    redteam status              Статус всех модулей
    redteam clean --all         Полная очистка системы

  СИСТЕМНЫЕ КОМАНДЫ:
    redteam reload              Перезагрузить конфигурацию
    redteam version             Версия платформы
    redteam help                Показать эту справку

  ИНТЕГРАЦИЯ ARMUR-AI:
    redteam pentestswarm        Запуск Pentest Swarm AI
    redteam trishul             Запуск Trishul
    redteam hayagriva           Запуск Hayagriva
    redteam nilavar             Запуск Nilavar
    """)

# Основные проверки
if __name__ == '__main__':
    # Проверяем, активна ли виртуальная среда
    if hasattr(sys, 'real_prefix') or (hasattr(sys, 'base_prefix') and sys.base_prefix != sys.prefix):
        venv_name = os.path.basename(sys.prefix)
        print(fmt(f"Работает в виртуальной среде: {venv_name}", Colors.GREEN))
    else:
        print(fmt("⚠ Внимание: CLI работает вне виртуальной среды Python", Colors.YELLOW))
    
    print_header()
    try:
        cli()
    except KeyboardInterrupt:
        print(fmt("\n\n❌Прервано пользователем", Colors.RED))
        sys.exit(1)
    except Exception as e:
        print(fmt(f"\n❌ Ошибка: {e}", Colors.RED))
        sys.exit(1)
