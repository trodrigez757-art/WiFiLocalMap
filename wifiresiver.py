import csv
import contextlib
import ctypes
import html
import io
import ipaddress
import json
import math
import os
import platform
import queue
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from tkinter import filedialog, messagebox, ttk
from time import perf_counter
from xml.etree import ElementTree


BG = "#05050A"
BG_ALT = "#0B0C15"
PANEL = "#121420"
PANEL_ALT = "#171A27"
FG = "#E0E6ED"
MUTED = "#7A859E"
ACCENT = "#FCEE09"
CYAN = "#00F0FF"
ACCENT_SOFT = "#252407"
MAGENTA = "#FF003C"
WARNING = "#FF003C"
GRID = "#17323F"
BORDER = "#00F0FF"
NODE_COLORS = ["#FCEE09", "#00F0FF", "#FF003C", "#7A859E", "#E0E6ED"]
HUD_FONT = ("Consolas", 9, "bold")
MONO_FONT = ("JetBrains Mono", "Fira Code", "Consolas")
CHAMFER_SIZE = 14
MICRO_TEXT = "SYS.VER // 2.077"

RU_EN = {
	"РАЗМЕР ОКНА": "WINDOW SIZE",
	"Сети вокруг": "Nearby networks",
	"Адаптеры": "Adapters",
	"Клиенты": "Clients",
	"Wi-Fi сети": "Wi-Fi networks",
	"Клиенты роутера": "Router clients",
	"Интерфейсы": "Interfaces",
	"Роутер": "Router",
	"Сеть": "Network",
	"Безопасность": "Security",
	"Мониторинг": "Monitoring",
	"Скачанные файлы": "Saved files",
	"Обновить список сетей": "Refresh networks",
	"Автообновление": "Auto-refresh",
	"каждые": "every",
	"Экспорт всей информации": "Export all information",
	"Показываются точки доступа, не подключённые к ним устройства": "Access points are shown, not the devices connected to them",
	"Импортировать CSV Wi-Fi": "Import Wi-Fi CSV",
	"Сохранить вывод CSV/TXT": "Save output as CSV/TXT",
	"Сначала выполните сканирование Wi-Fi или импортируйте CSV.": "Scan for Wi-Fi networks or import a CSV first.",
	"Сигнал": "Signal",
	"Канал": "Channel",
	"Радио": "Radio",
	"Диапазон": "Band",
	"Частота": "Frequency",
	"Аутентификация": "Authentication",
	"Шифрование": "Encryption",
	"Оценка защиты": "Security assessment",
	"Импортировать CSV роутера": "Import router CSV",
	"Открыть карту сети": "Open network map",
	"Импортируйте список клиентов с роутера, которым вы управляете. Поддерживаются столбцы device/name, ip, mac; также русские названия.": "Import a client list from a router you manage. Supported columns: device/name, ip, mac, and their Russian equivalents.",
	"Устройство": "Device",
	"IP-адрес": "IP address",
	"MAC-адрес": "MAC address",
	"Обновить интерфейсы": "Refresh interfaces",
	"Состояние беспроводных адаптеров и параметры активного подключения": "Wireless adapter status and active connection details",
	"Интерфейс": "Interface",
	"Адаптер": "Adapter",
	"Состояние": "State",
	"Обновить данные роутера": "Refresh router details",
	"Параметры текущего сетевого шлюза": "Current network gateway details",
	"Параметр": "Parameter",
	"Значение": "Value",
	"Сканировать локальную сеть": "Scan local network",
	"Экспорт списка сети": "Export network list",
	"Сканировать уязвимости": "Scan for vulnerabilities",
	"Подсеть определяется автоматически": "Subnet is detected automatically",
	"CIDR локальной сети:": "Local network CIDR:",
	"В подсети адаптера, максимум 256 адресов": "Within the adapter subnet, up to 256 addresses",
	"Трассировка выбранного IP": "Trace selected IP",
	"Карта локальной сети": "Local network map",
	"Запустить полный аудит": "Run full audit",
	"Поиск скрытых устройств": "Find hidden devices",
	"Экспорт отчёта": "Export report",
	"Аудит ещё не выполнялся": "No audit has been run yet",
	"Источник": "Source",
	"Видимость": "Visibility",
	"Риск": "Risk",
	"Почему подозрительно": "Why it is suspicious",
	"Искать IoT в локальной сети": "Find IoT devices on local network",
	"Сначала выполните поиск в своей локальной сети": "Scan your local network first",
	"Категория": "Category",
	"Начать BLE-сканирование": "Start BLE scan",
	"Остановить": "Stop",
	"Аудит GATT": "GATT audit",
	"BLE-модуль остановлен": "BLE module is stopped",
	"СКОРОСТЬ СЕТЕВОГО АДАПТЕРА": "NETWORK ADAPTER SPEED",
	"Приём:": "Receive:",
	"Передача:": "Send:",
	"Суммарные счётчики адаптеров этого компьютера; трафик отдельных устройств и содержимое пакетов не анализируются.": "Combined counters for this computer's adapters; traffic from individual devices and packet contents are not inspected.",
	"MAC компьютера:": "Computer MAC:",
	"Отправить magic packet": "Send magic packet",
	"Устройство должно поддерживать WoL, иметь включённую функцию в BIOS/UEFI и быть доступно в локальном широковещательном сегменте.": "The device must support WoL, have it enabled in BIOS/UEFI, and be reachable on the local broadcast segment.",
	"NETFLOW V9 · СВОДКА ПО ПРОТОКОЛАМ": "NETFLOW V9 · PROTOCOL SUMMARY",
	"IP экспортера:": "Exporter IP:",
	"UDP порт:": "UDP port:",
	"Начать приём": "Start receiving",
	"Экспорт сводки": "Export summary",
	"Отключено · настройте ваш роутер отправлять NetFlow v9 на локальный адрес этого ПК.": "Disabled · configure your router to send NetFlow v9 to this PC's local address.",
	"Протокол": "Protocol",
	"Записей": "Records",
	"Байты": "Bytes",
	"Принимаются только пакеты NetFlow v9 от указанного IP в локальной подсети. Адреса узлов и содержимое пакетов не сохраняются; NetFlow v9 не аутентифицирован, ограничьте входящий UDP порт в брандмауэре.": "Only NetFlow v9 packets from the specified IP on the local subnet are accepted. Host addresses and packet contents are not stored. NetFlow v9 is unauthenticated; restrict the inbound UDP port in your firewall.",
	"Обновить список": "Refresh list",
	"Открыть файл": "Open file",
	"Показать папку": "Show folder",
	"Здесь отображаются файлы, сохранённые из вкладок приложения.": "Files saved from the app's tabs are shown here.",
	"Файл": "File",
	"Формат": "Format",
	"Дата сохранения": "Date saved",
	"Расположение": "Location",
	"Сканирование Wi-Fi доступно; список клиентов загружается из CSV роутера.": "Wi-Fi scanning is available; the client list is loaded from a router CSV.",
	"ЛОКАЛЬНАЯ СЕТЬ  /  ОБЗОР ЭФИРА И КЛИЕНТОВ": "LOCAL NETWORK / RADIO AND CLIENT OVERVIEW",
	"HUD.SYS ГОТОВ  ·  WINDOWS NETWORK INTERFACE": "HUD.SYS READY · WINDOWS NETWORK INTERFACE",
	"Настройки окна": "Window settings",
	"Минимум: 720 × 480. Размер сохраняется автоматически.": "Minimum: 720 × 480. Size is saved automatically.",
	"Ширина": "Width",
	"Высота": "Height",
	"Стандарт": "Default",
	"Широкий": "Wide",
	"Сбросить": "Reset",
	"Применить": "Apply",
	"Некорректный размер": "Invalid size",
	"Укажите целые размеры шире минимума 720 × 480.": "Enter whole-number dimensions of at least 720 × 480.",
	"Обновлено: ": "Updated: ",
	"Счётчики недоступны: ": "Counters unavailable: ",
	"Windows не вернула счётчики сетевых адаптеров.": "Windows did not return network adapter counters.",
	" · все адаптеры этого компьютера": " · all adapters on this computer",
	"Вывод сохранён: ": "Output saved: ",
	"Wake-on-LAN пакет отправлен на широковещательный адрес локальной сети.": "Wake-on-LAN packet sent to the local network broadcast address.",
	"Остановить приём": "Stop receiving",
	"Сканирование…": "Scanning…",
	"Сканирование локальной сети…": "Scanning local network…",
	"Аудит уязвимостей…": "Auditing vulnerabilities…",
	"Поиск скрытых…": "Finding hidden devices…",
	"Трассировка…": "Tracing…",
	"Сканирование BLE…": "Scanning BLE…",
	"Сканирование завершено": "Scan complete",
	"Ошибка сканирования": "Scan error",
	"Обновление списка Wi-Fi-сетей…": "Refreshing Wi-Fi network list…",
	"Данные роутера обновлены": "Router details refreshed",
	"Активный шлюз роутера не найден": "Active router gateway not found",
	"Подсеть: ": "Subnet: ",
	" · узлов: ": " · hosts: ",
	"Сканирование локальной подсети началось": "Local subnet scan started",
	"Сетевое сканирование завершено: найдено устройств ": "Network scan complete: devices found ",
	"Ищем вероятные IoT-устройства в подключённой подсети": "Looking for likely IoT devices on the connected subnet",
	"Вероятных IoT-устройств: ": "Likely IoT devices: ",
	" · проверена подсеть ": " · subnet checked: ",
	"локальной сети": "local network",
	"Поиск IoT завершён: найдено кандидатов ": "IoT search complete: candidates found ",
	"Выполняется локальная проверка уязвимостей": "Running local vulnerability checks",
	"Поиск скрытых устройств по ARP и ответам сети начался": "Searching for hidden devices using ARP and network responses",
	"BLE scan активен · ожидаются Advertising Data": "BLE scan active · waiting for advertising data",
	"BLE-ошибка: ": "BLE error: ",
	"Не удалось запустить BLE: ": "Could not start BLE: ",
	"BLE scan активен · устройств: ": "BLE scan active · devices: ",
	"BLE-сканирование остановлено · устройств: ": "BLE scan stopped · devices: ",
	"Сканирование локальной сети доступно": "Local network scanning is available",
	"Выберите IP в списке или нажмите на карточку устройства.": "Select an IP from the list or click a device card.",
	"Все устройства": "All devices",
	"Выбрать IP:": "Select IP:",
	"УСТРОЙСТВ:": "DEVICES:",
	"ШЛЮЗ": "GATEWAY",
	"не определён": "not detected",
	"Тип не определён": "Type not detected",
	"IP не определён": "IP not detected",
	"Шлюз · IP: ": "Gateway · IP: ",
	"Имя:": "Name:",
	"Производитель/тип:": "Vendor/type:",
	"Статус:": "Status:",
	"Адреса": "Addresses",
	"Производитель": "Vendor",
	"DNS-имя": "DNS name",
	"NetBIOS": "NetBIOS",
	"Статус": "Status",
	"Задержка": "Latency",
	"Обнаружен через": "Discovered via",
	"Определённый тип": "Detected type",
	"Уверенность": "Confidence",
	"Основание": "Evidence",
	"Название": "Name",
	"Покрытие": "Coverage",
	"Бесплатно": "Free",
	"Слабая: без защиты": "Weak: open network",
	"Слабая: WEP": "Weak: WEP",
	"Слабая: WPS включён": "Weak: WPS enabled",
	"Надёжная: WPA3": "Strong: WPA3",
	"Обычная: WPA2": "Standard: WPA2",
	"Неизвестно": "Unknown",
	"неизвестно": "unknown",
	"Слабый": "Weak",
	"Хороший": "Good",
	"Отличный": "Excellent",
	"Удовлетворительный": "Fair",
	"Все файлы": "All files",
	"Текстовый отчёт": "Text report",
	"Сохранённые файлы": "Saved files",
	"Ошибка экспорта": "Export error",
	"Ошибка импорта": "Import error",
	"Нет данных": "No data",
	"Сначала выполните сканирование локальной подсети.": "Scan the local subnet first.",
	"Сначала выполните сканирование локальной сети.": "Scan the local network first.",
	"Сначала выполните сканирование Wi-Fi.": "Scan for Wi-Fi networks first.",
	"Сначала выполните сканирование Bluetooth LE.": "Scan for Bluetooth LE devices first.",
	"Сначала импортируйте список клиентов из CSV роутера.": "Import a router client list from CSV first.",
	"Узел не выбран": "No host selected",
	"Выберите найденный локальный IP-адрес в таблице.": "Select a discovered local IP address in the table.",
	"Трассировка недоступна": "Trace unavailable",
	"Трассировка ограничена": "Trace restricted",
	"Разрешена только трассировка к найденному узлу текущей локальной подсети.": "Tracing is only allowed to a discovered host on the current local subnet.",
	"Bluetooth недоступен": "Bluetooth unavailable",
	"BLE-сканирование доступно только в Windows.": "BLE scanning is only available on Windows.",
	"BLE-узел не выбран": "No BLE device selected",
	"Выберите устройство в таблице BLE.": "Select a device in the BLE table.",
	"Неверный BLE-адрес": "Invalid BLE address",
	"Выбранный адрес не является 48-битным BLE-адресом.": "The selected address is not a 48-bit BLE address.",
	"GATT-аудит не выполнен": "GATT audit failed",
	"Сервисов: ": "Services: ",
	"Отчёт безопасности экспортирован: ": "Security report exported: ",
	"Список сети экспортирован: ": "Network list exported: ",
	"Информация о Wi-Fi экспортирована: ": "Wi-Fi information exported: ",
	"Загружено Wi-Fi-сетей из CSV: ": "Wi-Fi networks loaded from CSV: ",
	"Загружено устройств из локального CSV: ": "Devices loaded from local CSV: ",
	"Сначала получите или загрузите вывод во вкладке.": "Collect or load output from a tab first.",
	"Сканирование локальной сети": "Local network scan",
	"СЕТИ ВОКРУГ": "NEARBY NETWORKS",
	"АДАПТЕРЫ": "ADAPTERS",
	"КЛИЕНТЫ": "CLIENTS",
	"Сохранённых файлов пока нет": "No saved files yet",
	"Ожидание NetFlow v9": "Waiting for NetFlow v9",
	"Ожидание данных NetFlow v9": "Waiting for NetFlow v9 data",
	"Беспроводные интерфейсы не найдены": "No wireless interfaces found",
	"Нет сетей в зоне действия": "No networks in range",
	"Данные роутера недоступны": "Router details unavailable",
	"Сканирование в процессе": "Scan in progress",
	"Активные устройства не найдены": "No active devices found",
	"IoT-устройства не найдены": "No IoT devices found",
	"Скрытые устройства не обнаружены": "No hidden devices detected",
	"CSV пока не содержит устройств": "The CSV does not contain any devices yet",
	"Ожидание BLE Advertising Data": "Waiting for BLE advertising data",
	"5 с": "5 s",
	"10 с": "10 s",
	"30 с": "30 s",
	"60 с": "60 s",
	"Сохранить вывод": "Save output",
	"Текстовый файл": "Text file",
	"CSV сетей": "Network CSV",
	"Экспорт отчёта BLE": "Export BLE report",
	"Экспорт отчёта безопасности": "Export security report",
	"Экспорт информации о Wi-Fi": "Export Wi-Fi information",
	"Выберите CSV со списком сетей Wi-Fi или клиентов роутера": "Select a CSV with Wi-Fi networks or router clients",
	"Не удалось загрузить список файлов": "Could not load saved files",
	"Файл не выбран": "No file selected",
	"В CSV должны быть столбцы SSID для сетей Wi-Fi либо MAC/IP для клиентов роутера.": "The CSV must contain SSID columns for Wi-Fi networks or MAC/IP columns for router clients.",
	"Выберите файл в списке.": "Select a file from the list.",
	"Не удалось открыть файл": "Could not open file",
	"Не удалось открыть папку": "Could not open folder",
	"Не удалось отправить WoL": "Could not send WoL packet",
	"Не удалось запустить NetFlow": "Could not start NetFlow",
	"Не удалось просканировать Wi-Fi": "Could not scan for Wi-Fi networks",
	"Не удалось определить подсеть": "Could not determine subnet",
	"Диапазон недоступен": "Range unavailable",
	"Поиск скрытых устройств невозможен": "Cannot search for hidden devices",
	"Подсеть недоступна": "Subnet unavailable",
	"Подсеть неизвестна": "Subnet unknown",
	"показана логическая связь через шлюз, а не физические соединения": "logical links through the gateway are shown, not physical connections",
	"Имя хоста:": "Hostname:",
	"Открытые порты:": "Open ports:",
	"Тип узла:": "Device type:",
	"Уверенность:": "Confidence:",
	"Риск:": "Risk:",
	"Найдены риски:": "Findings:",
	"Не проверено": "Not checked",
	"низкая": "low",
	"низкий": "low",
	"Сигнал:": "Signal:",
	"Канал:": "Channel:",
	"Радио:": "Radio:",
	"Диапазон:": "Band:",
	"Частота:": "Frequency:",
	"ИМЯ": "NAME",
	"ТИП АДРЕСА": "ADDRESS TYPE",
	"ПРОИЗВОДИТЕЛЬ": "VENDOR",
	"ПРИВАТНОСТЬ": "PRIVACY",
	"ФЛАГИ": "FLAGS",
	"Сканирование локальной сети началось": "Local network scan started",
	"Проверка уязвимостей завершена: признаков риска у ": "Vulnerability scan complete: risk indicators on ",
	" устройств": " devices",
	"Запустите сканирование сети перед аудитом уязвимостей": "Scan the network before running a vulnerability audit",
	"ПОЛНЫЙ АУДИТ: ЗАПУЩЕН": "FULL AUDIT: RUNNING",
	"АУДИТ ЗАВЕРШЁН": "AUDIT COMPLETE",
	"Риск-узлов:": "Risk hosts:",
	"Скрытых:": "Hidden:",
	"Поиск скрытых устройств завершён: найдено ": "Hidden-device search complete: found ",
	" узлов": " hosts",
	"Счётчики ": "Counters ",
	"Слушаю ": "Listening on ",
	"; принимаю только от ": "; accepting only from ",
	"Приём активен · агрегировано протоколов: ": "Receiving · protocols aggregated: ",
	"Ошибка пакета экспортера: ": "Exporter packet error: ",
	"Приём NetFlow v9 остановлен.": "NetFlow v9 receiving stopped.",
	"Приём NetFlow v9 завершён.": "NetFlow v9 receiving finished.",
	"Сканирование завершено: найдено сетей ": "Scan complete: networks found ",
	"Обновление данных роутера…": "Refreshing router details…",
	"Имя устройства": "Device name",
	"Трассировка локального маршрута до ": "Tracing local route to ",
	"Трассировка до ": "Trace to ",
	" завершена": " complete",
	"Трассировка внутри локальной сети до ": "Tracing within local network to ",
	"Точная частота получена для ": "Exact frequency obtained for ",
	" BSSID через Windows WLAN API.": " BSSIDs via the Windows WLAN API.",
	"Точная частота не получена; диапазон может быть оценён по номеру канала.": "Exact frequency unavailable; band may be estimated from the channel number.",
	" Предупреждение WLAN API: ": " WLAN API warning: ",
	" · WPS помечается только при наличии явных данных.": " · WPS is flagged only when explicitly reported.",
	"нет достоверных данных": "no reliable data",
	"точек ": "networks ",
	", меньше всего соседних сетей на канале ": ", fewest neighboring networks on channel ",
	"Имя адаптера": "Adapter name",
	"Описание адаптера": "Adapter description",
	"IP-адрес компьютера": "Computer IP address",
	"Маска подсети": "Subnet mask",
	"Шлюз роутера": "Router gateway",
	"DHCP-сервер": "DHCP server",
	"DNS-серверы": "DNS servers",
	"MAC-адрес адаптера": "Adapter MAC address",
	"Аренда получена": "Lease obtained",
	"Аренда истекает": "Lease expires",
	"Статус адаптера": "Adapter status",
	"точек доступа: ": "access points: ",
	", беспроводных интерфейсов: ": ", wireless interfaces: ",
	". Список клиентов роутера доступен только через CSV.": ". Router clients are only available via CSV.",
	"Отчёт BLE сохранён: ": "BLE report saved: ",
	"Не удалось обновить Wi-Fi-сети: ": "Could not refresh Wi-Fi networks: ",
	"Не удалось обновить интерфейсы": "Could not refresh interfaces",
	"Не удалось обновить данные роутера": "Could not refresh router details",
	"ТЕРМИНАЛ": "TERMINAL",
	"Терминал системы": "System terminal",
	"Локальные команды приложения": "Local application commands",
	"Выполнить": "Run",
	"Введите help, чтобы увидеть список доступных команд.": "Enter help to see the available commands.",
	"Активно": "Active",
	"Отключено": "Disconnected",
	"Сетевые интерфейсы не найдены": "No network interfaces found",
	"Сначала": "First, ",
	"ОЖИДАНИЕ": "WAITING",
	"GATT-аудит · ": "GATT audit · ",
	"GATT-аудит ": "GATT audit ",
	"Аудит GATT запущен для ": "GATT audit started for ",
	": сервисов ": ": services ",
	"СЕРВИС ": "SERVICE ",
	"ХАРАКТЕРИСТИКА ": "CHARACTERISTIC ",
	"Устройств: ": "Devices: ",
	"Тип: ": "Type: ",
	"Флаги: ": "Flags: ",
	"Дата:": "Date:",
	"точная частота получена": "exact frequency obtained",
}

RU_EN_ITEMS = tuple(sorted(RU_EN.items(), key=lambda item: len(item[0]), reverse=True))
EN_RU_EXACT = {translation: source for source, translation in RU_EN.items()}
EN_RU_ITEMS = tuple(sorted(
	((translation, source) for source, translation in RU_EN.items()),
	key=lambda item: len(item[0]),
	reverse=True,
))

BLUETOOTH_COMPANY_IDS = {
	0x004C: "Apple",
	0x0059: "Nordic Semiconductor",
	0x0006: "Microsoft",
	0x0075: "Samsung",
	0x00E0: "Google",
	0x0157: "Huawei",
	0x038F: "Xiaomi",
	0x0131: "Xiaomi",
	0x000D: "Texas Instruments",
	0x000C: "Ericsson",
	0x005F: "Google",
	0x00F0: "Sony",
}

BLE_AD_TYPES = {
	0x01: "Flags",
	0x02: "16-bit UUID (incomplete)",
	0x03: "16-bit UUID (complete)",
	0x06: "128-bit UUID (incomplete)",
	0x07: "128-bit UUID (complete)",
	0x08: "Short Local Name",
	0x09: "Complete Local Name",
	0x0A: "TX Power",
	0x16: "Service Data (16-bit)",
	0x19: "Appearance",
	0xFF: "Manufacturer Specific",
}


def parse_ble_advertising_data(raw_hex):
	"""Парсинг структура BLE Advertising Data: Length, AD Type, AD Payload."""
	try:
		payload = bytes.fromhex(str(raw_hex).replace(":", "").replace(" ", "").strip())
	except (ValueError, AttributeError):
		return []
	items = []
	offset = 0
	while offset < len(payload):
		length = payload[offset]
		offset += 1
		if length == 0:
			break
		if offset + length > len(payload):
			items.append({"type": "Malformed", "type_hex": "--", "hex": payload[offset:].hex(" ").upper(), "description": "Неполная AD structure"})
			break
		data = payload[offset:offset + length]
		offset += length
		ad_type = data[0]
		ad_payload = data[1:]
		item = {
			"type": BLE_AD_TYPES.get(ad_type, f"AD Type 0x{ad_type:02X}"),
			"type_hex": f"0x{ad_type:02X}",
			"hex": ad_payload.hex(" ").upper(),
			"raw_hex": payload[max(0, offset - length - 1):offset].hex(" ").upper(),
			"description": "",
		}
		if ad_type == 0x01:
			flags = int.from_bytes(ad_payload, "little") if ad_payload else 0
			names = []
			flag_map = {
				0x01: "LE Limited Discoverable",
				0x02: "LE General Discoverable",
				0x04: "BR/EDR Not Supported",
				0x08: "Simultaneous LE and BR/EDR (Controller)",
				0x10: "Simultaneous LE and BR/EDR (Host)",
			}
			names = [name for bit, name in flag_map.items() if flags & bit]
			item["description"] = ", ".join(names) if names else "Флаги отсутствуют"
		elif ad_type in (0x08, 0x09):
			item["description"] = ad_payload.decode("utf-8", errors="replace")
		elif ad_type in (0x02, 0x03, 0x06, 0x07):
			uuids = []
			width = 2 if ad_type in (0x02, 0x03) else 16
			for index in range(0, len(ad_payload), width):
				value = ad_payload[index:index + width]
				if len(value) != width:
					break
				uuids.append(value[::-1].hex("-").upper())
			item["description"] = ", ".join(uuids)
		elif ad_type == 0x0A:
			tx_power = int.from_bytes(ad_payload[:1], "little", signed=True) if ad_payload else 0
			item["description"] = f"{tx_power} dBm"
		elif ad_type == 0xFF:
			if len(ad_payload) >= 2:
				company_id = int.from_bytes(ad_payload[:2], "little")
				item["description"] = BLUETOOTH_COMPANY_IDS.get(company_id, f"Unknown Company ID 0x{company_id:04X}")
				item["company_id"] = f"0x{company_id:04X}"
			else:
				item["description"] = "Недостаточно данных для Company ID"
		elif ad_type == 0x16:
			item["description"] = "Service Data"
		items.append(item)
	return items


def classify_ble_mac(address):
	"""Определяет тип BLE-адреса по старшим двум битам первого байта."""
	try:
		normalized = str(address).replace("-", ":").upper()
		first = int(normalized.split(":")[0], 16)
	except (ValueError, IndexError, AttributeError):
		return "неизвестно"
	bits = first >> 6
	if bits == 0b11:
		return "Static random"
	if bits == 0b01:
		return "Resolvable private random"
	if bits == 0b00:
		return "Non-resolvable private random"
	return "Public"


def format_rssi(rssi):
	try:
		value = int(rssi)
	except (TypeError, ValueError):
		return "—"
	if value >= -55:
		label = "Excellent"
	elif value >= -67:
		label = "Good"
	elif value >= -75:
		label = "Fair"
	else:
		label = "Weak"
	return f"{value} dBm · {label}"


def wifi_signal_quality(signal):
	value = str(signal or "").strip()
	match = re.search(r"-?\d+", value)
	if not match:
		return "unknown"
	level = int(match.group())
	if "dbm" in value.lower() or level < 0:
		if level >= -55:
			return "excellent"
		if level >= -67:
			return "good"
		if level >= -75:
			return "fair"
		return "weak"
	if level >= 70:
		return "excellent"
	if level >= 50:
		return "good"
	if level >= 30:
		return "fair"
	return "weak"


def classify_wifi_security(network):
	authentication = str(network.get("authentication", "")).strip().upper()
	cipher = str(network.get("cipher", "")).strip().upper()
	wps = str(network.get("wps", "")).strip().lower()
	security_text = f"{authentication} {cipher}"
	if "WEP" in security_text:
		return "Слабая: WEP", "weak"
	if wps in ("yes", "true", "1", "on", "enabled", "включен", "включён", "да"):
		return "Слабая: WPS включён", "weak"
	if "WPS" in security_text:
		return "Слабая: WPS включён", "weak"
	if not authentication or any(marker in authentication for marker in ("OPEN", "ОТКРЫТА", "ОТКРЫТАЯ", "NONE")):
		return "Слабая: без защиты", "weak"
	if "WPA3" in security_text:
		return "Надёжная: WPA3", "secure"
	if "WPA2" in security_text:
		return "Обычная: WPA2", "standard"
	return "Неизвестно", "unknown"


def spherical_positions(count, width, height):
	"""Распределяет узлы по поверхности сферы и возвращает плоские координаты."""
	count = max(0, int(count))
	if count == 0:
		return []
	center_x = width / 2
	center_y = height / 2
	radius = max(50, min(width, height) * 0.34)
	golden_angle = math.pi * (3 - math.sqrt(5))
	positions = []
	for index in range(count):
		y_fraction = (index + 0.5) / count
		latitude = math.acos(1 - 2 * y_fraction)
		longitude = golden_angle * index
		x_3d = math.sin(latitude) * math.cos(longitude)
		y_3d = math.sin(latitude) * math.sin(longitude)
		z_3d = math.cos(latitude)
		depth_scale = 1 - z_3d * 0.16
		positions.append({
			"center": (
				center_x + x_3d * radius,
				center_y - y_3d * radius,
			),
			"z": z_3d,
			"scale": depth_scale,
		})
	return positions

OUI_VENDOR = {
	"00:16:6B": "Samsung", "00:1A:8A": "Samsung", "84:38:38": "Samsung",
	"00:25:00": "Apple", "00:17:F2": "Apple", "00:1B:63": "Apple", "3C:22:FB": "Apple", "AC:BC:32": "Apple",
	"50:C7:BF": "TP-Link", "10:27:F5": "TP-Link", "4C:E1:73": "TP-Link",
	"00:14:6C": "Netgear", "00:0D:88": "D-Link", "24:5A:4C": "Ubiquiti",
	"00:00:0C": "Cisco", "00:1A:92": "ASUS", "00:E0:FC": "Huawei",
	"64:09:80": "Xiaomi", "50:64:2B": "Xiaomi", "10:2A:B3": "Xiaomi",
	"24:0A:C4": "Espressif", "24:6F:28": "Espressif", "A4:CF:12": "Espressif",
	"B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
	"00:1F:A7": "Sony", "FC:0F:E7": "Sony",
	"00:1C:62": "LG Electronics", "14:C9:13": "LG Electronics",
	"00:1E:0B": "HP", "3C:D9:2B": "HP", "28:80:23": "HP",
	"00:00:48": "Epson", "00:1B:A9": "Brother",
	"00:00:85": "Canon", "00:1E:8F": "Canon",
	"00:14:22": "Dell", "00:1B:21": "Intel", "00:E0:4C": "Realtek",
	"7C:ED:8D": "Microsoft", "28:18:78": "Microsoft",
	"00:09:BF": "Nintendo", "E8:4E:CE": "Nintendo",
	"18:B4:30": "Nest Labs", "F4:F5:D8": "Google",
	"DC:A9:04": "Philips", "00:1F:E1": "Philips",
}
PRIVATE_NETWORKS = tuple(
	ipaddress.IPv4Network(value)
	for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


class NetFlowV9Collector:
	PROTOCOLS = {
		1: "ICMP",
		2: "IGMP",
		6: "TCP",
		17: "UDP",
		41: "IPv6",
		47: "GRE",
		50: "ESP",
		58: "ICMPv6",
		89: "OSPF",
		132: "SCTP",
	}

	def __init__(self):
		self.templates = {}

	def ingest(self, packet, exporter):
		if len(packet) < 20:
			raise ValueError("Слишком короткий пакет NetFlow v9.")
		version, _count, _uptime, _timestamp, _sequence, source_id = struct.unpack_from("!HHIIII", packet)
		if version != 9:
			raise ValueError(f"Ожидался NetFlow v9, получена версия {version}.")

		records = []
		offset = 20
		while offset < len(packet):
			if len(packet) - offset < 4:
				if any(packet[offset:]):
					raise ValueError("Повреждён заголовок FlowSet.")
				break
			flowset_id, length = struct.unpack_from("!HH", packet, offset)
			if length < 4 or offset + length > len(packet):
				raise ValueError("Некорректная длина FlowSet.")
			payload = packet[offset + 4:offset + length]
			key = (exporter, source_id, flowset_id)
			if flowset_id == 0:
				self._read_templates(payload, exporter, source_id)
			elif flowset_id >= 256:
				fields = self.templates.get(key)
				if fields:
					records.extend(self._read_records(payload, fields))
			offset += length
		return records

	def _read_templates(self, payload, exporter, source_id):
		offset = 0
		while offset + 4 <= len(payload):
			template_id, field_count = struct.unpack_from("!HH", payload, offset)
			offset += 4
			if template_id == 0 and field_count == 0:
				break
			if field_count == 0:
				self.templates.pop((exporter, source_id, template_id), None)
				continue
			if field_count > 256 or offset + field_count * 4 > len(payload):
				raise ValueError("Некорректное описание шаблона NetFlow.")
			fields = []
			for _ in range(field_count):
				field_type, field_length = struct.unpack_from("!HH", payload, offset)
				offset += 4
				if not field_length:
					raise ValueError("Шаблон NetFlow содержит поле нулевой длины.")
				fields.append((field_type, field_length))
			if len(self.templates) >= 256 and (exporter, source_id, template_id) not in self.templates:
				raise ValueError("Превышен лимит шаблонов NetFlow.")
			self.templates[(exporter, source_id, template_id)] = tuple(fields)

	def _read_records(self, payload, fields):
		record_length = sum(length for _field_type, length in fields)
		if not record_length:
			return []
		records = []
		offset = 0
		while offset + record_length <= len(payload):
			protocol = None
			byte_count = 0
			for field_type, field_length in fields:
				value = payload[offset:offset + field_length]
				if field_type == 4 and field_length <= 2:
					protocol = int.from_bytes(value, "big")
				elif field_type in (1, 23) and field_length <= 8:
					byte_count += int.from_bytes(value, "big")
				offset += field_length
			records.append({
				"protocol": self.PROTOCOLS.get(protocol, f"IP protocol {protocol}" if protocol is not None else "Неизвестный"),
				"bytes": byte_count,
			})
		if any(payload[offset:]):
			raise ValueError("FlowSet содержит неполную запись NetFlow.")
		return records


def create_wol_packet(mac):
	normalized = re.sub(r"[:-]", "", str(mac)).upper()
	if not re.fullmatch(r"[0-9A-F]{12}", normalized):
		raise ValueError("Укажите MAC-адрес в формате AA:BB:CC:DD:EE:FF.")
	return bytes.fromhex("FF" * 6 + normalized * 16)


def _run_text_command(command, timeout=8):
	return subprocess.run(
		command,
		capture_output=True,
		text=True,
		encoding="utf-8",
		errors="replace",
		timeout=timeout,
		check=True,
	).stdout


def read_unix_network_state():
	system = platform.system()
	interfaces = []
	default_route = {}
	if system == "Linux":
		addresses = json.loads(_run_text_command(["ip", "-j", "-4", "address", "show"]))
		routes = json.loads(_run_text_command(["ip", "-j", "route", "show", "default"]))
		for item in addresses:
			address = next(
				(
					entry for entry in item.get("addr_info", [])
					if entry.get("family") == "inet" and entry.get("scope") != "host"
				),
				{},
			)
			interfaces.append({
				"name": item.get("ifname", ""),
				"description": item.get("ifname", ""),
				"mac": item.get("address", ""),
				"state": "Активно" if item.get("operstate") == "UP" else "Отключено",
				"ipv4": address.get("local", ""),
				"subnet": str(address.get("prefixlen", "")),
				"ssid": "",
			})
		if routes:
			default_route = {
				"gateway": routes[0].get("gateway", ""),
				"interface": routes[0].get("dev", ""),
			}
	elif system == "Darwin":
		output = _run_text_command(["ifconfig", "-a"])
		current = None
		for line in output.splitlines():
			header = re.match(r"^([^\s:]+): flags=", line)
			if header:
				if current is not None:
					interfaces.append(current)
				name = header.group(1)
				current = {
					"name": name,
					"description": name,
					"mac": "",
					"state": "Активно" if "<UP," in line else "Отключено",
					"ipv4": "",
					"subnet": "",
					"ssid": "",
				}
			elif current is not None:
				ether = re.search(r"\bether\s+([0-9a-fA-F:]{17})", line)
				if ether:
					current["mac"] = ether.group(1).upper()
				ipv4 = re.search(r"\binet\s+(\d+(?:\.\d+){3})\s+netmask\s+(\S+)", line)
				if ipv4:
					current["ipv4"] = ipv4.group(1)
					mask = ipv4.group(2)
					try:
						mask_value = int(mask, 16) if mask.startswith("0x") else int(ipaddress.IPv4Address(mask))
						current["subnet"] = str(bin(mask_value).count("1"))
					except (ipaddress.AddressValueError, ValueError):
						current["subnet"] = ""
		if current is not None:
			interfaces.append(current)
		route_output = _run_text_command(["route", "-n", "get", "default"])
		default_route = {
			key: value.strip()
			for key, value in re.findall(r"^\s*(gateway|interface):\s*(\S+)", route_output, re.MULTILINE)
		}
	else:
		raise OSError(f"Поддерживаемая ОС: Windows, Linux и macOS; обнаружена {system or 'неизвестная ОС'}.")

	for interface in interfaces:
		interface["wireless"] = (
			interface["name"].lower().startswith(("wl", "wifi", "wlan"))
			or "wi-fi" in interface["description"].lower()
		)
	if system == "Darwin":
		try:
			ports = _run_text_command(["networksetup", "-listallhardwareports"])
		except (OSError, subprocess.SubprocessError):
			ports = ""
		current_port = ""
		for line in ports.splitlines():
			if line.startswith("Hardware Port:"):
				current_port = line.partition(":")[2].strip().lower()
			elif line.startswith("Device:") and current_port in ("wi-fi", "airport"):
				name = line.partition(":")[2].strip()
				for interface in interfaces:
					if interface["name"] == name:
						interface["wireless"] = True
						try:
							network_name = _run_text_command(["networksetup", "-getairportnetwork", name]).strip()
						except (OSError, subprocess.SubprocessError):
							continue
						if ":" in network_name:
							interface["ssid"] = network_name.partition(":")[2].strip()
	route_interface = default_route.get("interface", "")
	active = next(
		(
			item for item in interfaces
			if item["name"] == route_interface and item.get("ipv4")
		),
		None,
	)
	router_adapters = []
	if active:
		router_adapters.append({
			**active,
			"adapter": active["name"],
			"description": active["description"],
			"gateway": default_route.get("gateway", ""),
			"dhcp_server": "",
			"dhcp_enabled": "",
			"dns": [],
			"lease_obtained": "",
			"lease_expires": "",
		})
	return interfaces, router_adapters


def read_unix_wifi_state():
	system = platform.system()
	interfaces, router_adapters = read_unix_network_state()
	wireless_interfaces = [item for item in interfaces if item["wireless"]]
	networks = []
	if system == "Linux":
		output = _run_text_command([
			"nmcli", "--terse", "--escape", "yes", "--fields",
			"IN-USE,SSID,BSSID,SIGNAL,CHAN,SECURITY", "device", "wifi", "list",
		], timeout=15)
		for line in output.splitlines():
			fields = []
			value = []
			escaped = False
			for char in line:
				if escaped:
					value.append(char)
					escaped = False
				elif char == "\\":
					escaped = True
				elif char == ":":
					fields.append("".join(value))
					value = []
				else:
					value.append(char)
			fields.append("".join(value))
			if len(fields) < 6:
				continue
			_in_use, ssid, bssid, signal, channel, security = fields[:6]
			networks.append({
				"ssid": ssid or "(hidden)",
				"bssid": bssid.upper(),
				"signal": f"{signal}%" if signal else "",
				"channel": channel,
				"radio": "",
				"band": wifi_band({"channel": channel}),
				"frequency": "",
				"authentication": security or "OPEN",
				"cipher": "",
				"wps": "",
				"network_type": "",
			})
	elif system == "Darwin":
		airport = shutil.which("airport") or (
			"/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
		)
		if os.path.isfile(airport):
			output = _run_text_command([airport, "-s"], timeout=15)
			bssid_pattern = re.compile(r"(?i)([0-9a-f]{2}(?::[0-9a-f]{2}){5})")
			for line in output.splitlines()[1:]:
				match = bssid_pattern.search(line)
				if not match:
					continue
				ssid = line[:match.start()].strip()
				fields = line[match.end():].split()
				if len(fields) < 2:
					continue
				try:
					signal = int(fields[0])
				except ValueError:
					continue
				channel_match = re.match(r"\d+", fields[1])
				channel = channel_match.group() if channel_match else ""
				networks.append({
					"ssid": ssid or "(hidden)",
					"bssid": match.group(1).upper(),
					"signal": f"{signal} dBm",
					"channel": channel,
					"radio": "",
					"band": wifi_band({"channel": channel}),
					"frequency": "",
					"authentication": fields[4] if len(fields) > 4 else "Unknown",
					"cipher": "",
					"wps": "",
					"network_type": "",
				})
		else:
			payload = json.loads(_run_text_command(
				["system_profiler", "SPAirPortDataType", "-json"],
				timeout=30,
			))
			for interface in payload.get("SPAirPortDataType", []):
				for item in interface.get("spairport_airport_local_wireless_networks", []):
					ssid = item.get("spairport_airport_network_name", "")
					bssid = item.get("spairport_airport_network_bssid", "")
					if not re.fullmatch(r"(?i)[0-9a-f]{2}(?::[0-9a-f]{2}){5}", bssid):
						continue
					channel_match = re.search(
						r"\d+",
						str(item.get("spairport_airport_network_channel", "")),
					)
					signal_match = re.search(
						r"-?\d+",
						str(item.get("spairport_airport_network_signal_noise", "")),
					)
					channel = channel_match.group() if channel_match else ""
					networks.append({
						"ssid": ssid or "(hidden)",
						"bssid": bssid.upper(),
						"signal": f"{signal_match.group()} dBm" if signal_match else "",
						"channel": channel,
						"radio": "",
						"band": wifi_band({"channel": channel}),
						"frequency": "",
						"authentication": item.get("spairport_airport_network_security_mode", "Unknown"),
						"cipher": "",
						"wps": "",
						"network_type": "",
					})
	return {
		"networks": networks,
		"interfaces": wireless_interfaces,
		"router_adapters": router_adapters,
		"frequency_by_bssid": {},
		"frequency_error": "",
	}


def read_network_counters():
	if os.name != "nt":
		system = platform.system()
		counters = {}
		if system == "Linux":
			with open("/proc/net/dev", "r", encoding="utf-8") as stats_file:
				for line in stats_file.readlines()[2:]:
					if ":" not in line:
						continue
					name, values = line.split(":", 1)
					fields = values.split()
					if len(fields) >= 9:
						counters[name.strip()] = (int(fields[0]), int(fields[8]))
			return counters
		if system == "Darwin":
			output = _run_text_command(["netstat", "-ib"], timeout=5)
			lines = output.splitlines()
			header = next(
				(line.split() for line in lines if "Ibytes" in line.split() and "Obytes" in line.split()),
				[],
			)
			if not header:
				raise ValueError("netstat не вернул счётчики Ibytes/Obytes.")
			receive_index = header.index("Ibytes")
			send_index = header.index("Obytes")
			name_index = header.index("Name")
			for line in lines:
				fields = line.split()
				if len(fields) <= max(receive_index, send_index, name_index):
					continue
				name = fields[name_index]
				try:
					received, sent = int(fields[receive_index]), int(fields[send_index])
				except ValueError:
					continue
				previous = counters.get(name, (0, 0))
				counters[name] = (max(previous[0], received), max(previous[1], sent))
			return counters
		raise OSError(f"Мониторинг адаптеров не поддерживается в ОС {system or 'unknown'}.")
	command = (
		"$ErrorActionPreference = 'Stop'; "
		"Get-NetAdapterStatistics | Select-Object Name, ReceivedBytes, SentBytes | ConvertTo-Json -Compress"
	)
	result = subprocess.run(
		["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
		capture_output=True,
		text=True,
		encoding="utf-8",
		errors="replace",
		timeout=5,
	)
	if result.returncode:
		raise OSError(result.stderr.strip() or f"Get-NetAdapterStatistics завершилась с кодом {result.returncode}.")
	payload = json.loads(result.stdout or "[]")
	if isinstance(payload, dict):
		payload = [payload]
	if not isinstance(payload, list):
		raise ValueError("Windows вернула неизвестный формат счётчиков адаптеров.")
	counters = {}
	for adapter in payload:
		if not isinstance(adapter, dict):
			raise ValueError("Windows вернула некорректный счётчик адаптера.")
		name = str(adapter.get("Name", "")).strip()
		if name:
			counters[name] = (int(adapter["ReceivedBytes"]), int(adapter["SentBytes"]))
	return counters


def calculate_bandwidth_rates(previous, current, elapsed):
	if not previous or elapsed <= 0:
		return 0.0, 0.0
	shared = previous.keys() & current.keys()
	received = sum(max(0, current[name][0] - previous[name][0]) for name in shared)
	sent = sum(max(0, current[name][1] - previous[name][1]) for name in shared)
	return received / elapsed, sent / elapsed


def format_bandwidth(bytes_per_second):
	value = float(bytes_per_second)
	for unit in ("B/s", "KB/s", "MB/s", "GB/s"):
		if value < 1000 or unit == "GB/s":
			return f"{value:.1f} {unit}"
		value /= 1000


def write_structured_report(path, title, payload):
	extension = os.path.splitext(path)[1].lower()
	if extension == ".xml":
		root = ElementTree.Element("report", title=title)
		_append_xml_value(root, "data", payload)
		ElementTree.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)
		return
	if extension == ".html":
		content = html.escape(json.dumps(payload, ensure_ascii=False, indent=2))
		with open(path, "w", encoding="utf-8") as report:
			report.write(
				"<!doctype html><html lang=\"ru\"><meta charset=\"utf-8\">"
				"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
				"<title>" + html.escape(title) + "</title>"
				"<style>body{font:14px Consolas,monospace;background:#05050A;color:#E0E6ED;"
				"margin:2rem}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#121420;"
				"padding:1rem;border:1px solid #00F0FF;"
				"clip-path:polygon(14px 0,100% 0,100% calc(100% - 14px),calc(100% - 14px) 100%,0 100%,0 14px)}"
				"h1{color:#FCEE09;text-transform:uppercase;letter-spacing:.08em}</style><h1>" + html.escape(title) + "</h1>"
				"<pre>" + content + "</pre></html>"
			)
		return
	raise ValueError(f"Неподдерживаемый формат отчёта: {extension}")


def _append_xml_value(parent, name, value):
	tag = re.sub(r"[^A-Za-z0-9_.-]", "_", str(name))
	if not tag or not re.match(r"[A-Za-z_]", tag):
		tag = "item"
	element = ElementTree.SubElement(parent, tag)
	if isinstance(value, dict):
		for key, item in value.items():
			_append_xml_value(element, key, item)
	elif isinstance(value, (list, tuple)):
		for item in value:
			_append_xml_value(element, "item", item)
	elif value is not None:
		element.text = str(value)


class _WlanGuid(ctypes.Structure):
	_fields_ = (
		("data1", ctypes.c_uint32),
		("data2", ctypes.c_uint16),
		("data3", ctypes.c_uint16),
		("data4", ctypes.c_ubyte * 8),
	)


class _WlanInterfaceInfo(ctypes.Structure):
	_fields_ = (
		("interface_guid", _WlanGuid),
		("description", ctypes.c_wchar * 256),
		("state", ctypes.c_int),
	)


class _WlanInterfaceInfoList(ctypes.Structure):
	_fields_ = (
		("number_of_items", ctypes.c_uint32),
		("index", ctypes.c_uint32),
		("interfaces", _WlanInterfaceInfo * 1),
	)


class _Dot11Ssid(ctypes.Structure):
	_fields_ = (
		("length", ctypes.c_uint32),
		("bytes", ctypes.c_ubyte * 32),
	)


class _WlanRateSet(ctypes.Structure):
	_fields_ = (
		("length", ctypes.c_uint32),
		("rates", ctypes.c_uint16 * 126),
	)


class _WlanBssEntry(ctypes.Structure):
	_fields_ = (
		("ssid", _Dot11Ssid),
		("phy_id", ctypes.c_uint32),
		("bssid", ctypes.c_ubyte * 6),
		("bss_type", ctypes.c_int),
		("phy_type", ctypes.c_int),
		("rssi", ctypes.c_int32),
		("link_quality", ctypes.c_uint32),
		("in_reg_domain", ctypes.c_ubyte),
		("beacon_period", ctypes.c_uint16),
		("timestamp", ctypes.c_uint64),
		("host_timestamp", ctypes.c_uint64),
		("capability_information", ctypes.c_uint16),
		("center_frequency_khz", ctypes.c_uint32),
		("rate_set", _WlanRateSet),
		("ie_offset", ctypes.c_uint32),
		("ie_size", ctypes.c_uint32),
	)


class _WlanBssList(ctypes.Structure):
	_fields_ = (
		("total_size", ctypes.c_uint32),
		("number_of_items", ctypes.c_uint32),
		("entries", _WlanBssEntry * 1),
	)


def normalize_bssid(value):
	normalized = re.sub(r"[^0-9A-F]", "", str(value).upper())
	return normalized if len(normalized) == 12 else ""


def read_wifi_frequencies():
	if os.name != "nt":
		return {}, "Windows WLAN API is unavailable on this platform."
	wlan = ctypes.WinDLL("wlanapi.dll")
	wlan.WlanOpenHandle.argtypes = (
		ctypes.c_uint32,
		ctypes.c_void_p,
		ctypes.POINTER(ctypes.c_uint32),
		ctypes.POINTER(ctypes.c_void_p),
	)
	wlan.WlanOpenHandle.restype = ctypes.c_uint32
	wlan.WlanEnumInterfaces.argtypes = (
		ctypes.c_void_p,
		ctypes.c_void_p,
		ctypes.POINTER(ctypes.POINTER(_WlanInterfaceInfoList)),
	)
	wlan.WlanEnumInterfaces.restype = ctypes.c_uint32
	wlan.WlanGetNetworkBssList.argtypes = (
		ctypes.c_void_p,
		ctypes.POINTER(_WlanGuid),
		ctypes.c_void_p,
		ctypes.c_int,
		ctypes.c_int,
		ctypes.c_void_p,
		ctypes.POINTER(ctypes.POINTER(_WlanBssList)),
	)
	wlan.WlanGetNetworkBssList.restype = ctypes.c_uint32
	wlan.WlanFreeMemory.argtypes = (ctypes.c_void_p,)
	wlan.WlanCloseHandle.argtypes = (ctypes.c_void_p, ctypes.c_void_p)

	client_handle = ctypes.c_void_p()
	negotiated_version = ctypes.c_uint32()
	result = wlan.WlanOpenHandle(2, None, ctypes.byref(negotiated_version), ctypes.byref(client_handle))
	if result:
		raise OSError(result, f"WlanOpenHandle failed with Windows error {result}.")

	interface_list = ctypes.POINTER(_WlanInterfaceInfoList)()
	frequencies = {}
	errors = []
	try:
		result = wlan.WlanEnumInterfaces(client_handle, None, ctypes.byref(interface_list))
		if result:
			raise OSError(result, f"WlanEnumInterfaces failed with Windows error {result}.")
		if not interface_list:
			return frequencies, "Windows returned an empty WLAN interface list."

		interface_count = int(interface_list.contents.number_of_items)
		interface_offset = _WlanInterfaceInfoList.interfaces.offset
		interface_size = ctypes.sizeof(_WlanInterfaceInfo)
		for index in range(interface_count):
			address = ctypes.addressof(interface_list.contents) + interface_offset + index * interface_size
			interface = _WlanInterfaceInfo.from_address(address)
			bss_list = ctypes.POINTER(_WlanBssList)()
			result = wlan.WlanGetNetworkBssList(
				client_handle,
				ctypes.byref(interface.interface_guid),
				None,
				3,
				0,
				None,
				ctypes.byref(bss_list),
			)
			if result:
				if bss_list:
					wlan.WlanFreeMemory(bss_list)
				errors.append(f"{interface.description}: Windows error {result}")
				continue
			if not bss_list:
				errors.append(f"{interface.description}: Windows returned an empty BSS list.")
				continue
			try:
				entry_list = bss_list.contents
				entry_offset = _WlanBssList.entries.offset
				entry_size = ctypes.sizeof(_WlanBssEntry)
				if entry_list.total_size < entry_offset:
					errors.append(f"{interface.description}: invalid BSS list size returned by Windows.")
					continue
				available_bytes = int(entry_list.total_size) - entry_offset
				available_entries = available_bytes // entry_size
				entry_count = min(int(entry_list.number_of_items), available_entries)
				if entry_count < entry_list.number_of_items:
					errors.append(f"{interface.description}: incomplete BSS list returned by Windows.")
				for entry_index in range(entry_count):
					entry_address = ctypes.addressof(entry_list) + entry_offset + entry_index * entry_size
					entry = _WlanBssEntry.from_address(entry_address)
					bssid = "".join(f"{byte:02X}" for byte in entry.bssid)
					frequency_mhz = int(entry.center_frequency_khz) / 1000
					if bssid and 2000 <= frequency_mhz <= 8000:
						frequencies[bssid] = f"{frequency_mhz:g} MHz"
			finally:
				wlan.WlanFreeMemory(bss_list)
		if not interface_count:
			errors.append("Windows did not enumerate any wireless interfaces.")
	finally:
		if interface_list:
			wlan.WlanFreeMemory(interface_list)
		wlan.WlanCloseHandle(client_handle, None)
	return frequencies, "; ".join(errors)


def parse_wifi_networks(output):
	networks = []
	current = None
	current_bssid = None
	for line in output.splitlines():
		ssid_match = re.match(r"\s*SSID\s+\d+\s*:\s*(.*)", line, re.IGNORECASE)
		if ssid_match:
			if current:
				networks.append(current)
			current = {
				"ssid": ssid_match.group(1).strip() or "(скрытая сеть)",
				"bssid": "",
				"signal": "",
				"channel": "",
				"radio": "",
				"band": "",
				"frequency": "",
				"network_type": "",
				"authentication": "",
				"cipher": "",
				"wps": "",
			}
			current_bssid = None
			continue
		if current is None:
			continue
		bssid_match = re.match(r"\s*BSSID\s+\d+\s*:\s*(.*)", line, re.IGNORECASE)
		if bssid_match:
			if current_bssid:
				networks.append(current)
				current = dict(current)
				current.update({"bssid": "", "signal": "", "channel": "", "radio": "", "band": "", "frequency": ""})
			current["bssid"] = bssid_match.group(1).strip()
			current_bssid = current["bssid"]
			continue
		match = re.match(r"\s*([^:]+)\s*:\s*(.*)", line)
		if not match:
			continue
		label = re.sub(r"\s+", " ", match.group(1).strip()).lower()
		value = match.group(2).strip()
		field = {
			"signal": "signal",
			"сигнал": "signal",
			"channel": "channel",
			"канал": "channel",
			"radio type": "radio",
			"тип радио": "radio",
			"band": "band",
			"диапазон": "band",
			"frequency": "frequency",
			"частота": "frequency",
			"frequency (mhz)": "frequency",
			"частота (мгц)": "frequency",
			"network type": "network_type",
			"тип сети": "network_type",
			"authentication": "authentication",
			"тип проверки подлинности": "authentication",
			"шифрование": "cipher",
			"encryption": "cipher",
			"wps": "wps",
			"wps available": "wps",
			"wps enabled": "wps",
			"защищенная настройка wi-fi": "wps",
			"защищённая настройка wi-fi": "wps",
		}.get(label)
		if field:
			current[field] = value
	if current:
		networks.append(current)
	return networks


def parse_wifi_interfaces(output):
	interfaces = []
	current = None
	for line in output.splitlines():
		line = line.strip()
		if not line:
			continue
		match = re.match(r"^([^:]+)\s*:\s*(.*)$", line)
		if not match:
			continue
		label = re.sub(r"\s+", " ", match.group(1).strip()).lower()
		value = match.group(2).strip()
		if label in ("name", "имя", "interface name", "имя интерфейса"):
			if current:
				interfaces.append(current)
			current = {"name": value}
		elif current:
			field = {
				"description": "description",
				"описание": "description",
				"guid": "guid",
				"physical address": "mac",
				"физический адрес": "mac",
				"state": "state",
				"состояние": "state",
				"ssid": "ssid",
				"bssid": "bssid",
				"network type": "network_type",
				"тип сети": "network_type",
				"radio type": "radio",
				"тип радио": "radio",
				"authentication": "authentication",
				"тип проверки подлинности": "authentication",
				"cipher": "cipher",
				"шифрование": "cipher",
				"connection mode": "connection_mode",
				"режим подключения": "connection_mode",
				"channel": "channel",
				"канал": "channel",
				"receive rate (mbps)": "receive_rate",
				"скорость приема (мбит/с)": "receive_rate",
				"transmit rate (mbps)": "transmit_rate",
				"скорость передачи (мбит/с)": "transmit_rate",
				"signal": "signal",
				"сигнал": "signal",
			}.get(label)
			if field:
				current[field] = value
	if current:
		interfaces.append(current)
	return interfaces


def parse_netbios_name(output):
	for line in output.splitlines():
		match = re.match(r"^\s*([^\s<]+)\s+<00>\s+UNIQUE\b", line, re.IGNORECASE)
		if match and match.group(1).upper() not in ("WORKGROUP", "MSHOME"):
			return match.group(1)
	return ""


def validate_local_scan_network(requested, adapter_network):
	if adapter_network is None:
		raise ValueError("Сначала подключитесь к частной локальной сети.")
	try:
		network = ipaddress.IPv4Network(requested, strict=False) if requested else adapter_network
	except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as error:
		raise ValueError("Укажите корректный IPv4-диапазон в формате CIDR, например 192.168.1.0/24.") from error

	if not any(adapter_network.subnet_of(private_range) for private_range in PRIVATE_NETWORKS):
		raise ValueError("Текущий адаптер не подключён к частной сети RFC 1918.")
	if not any(network.subnet_of(private_range) for private_range in PRIVATE_NETWORKS):
		raise ValueError("Разрешено сканировать только частные локальные диапазоны RFC 1918.")
	if not network.subnet_of(adapter_network):
		raise ValueError("Диапазон должен находиться внутри подсети текущего сетевого адаптера.")
	if network.num_addresses > 256:
		raise ValueError("Диапазон ограничен 256 адресами; укажите более узкую локальную подсеть.")
	return network


def parse_router_info(output):
	adapters = []
	current = None

	for line in output.splitlines():
		stripped = line.strip()
		if not stripped:
			continue

		is_adapter_header = stripped.endswith(":") and (
			stripped.lower().startswith("адаптер ") or re.search(r"\badapter\b", stripped, re.IGNORECASE)
		)
		if is_adapter_header:
			if current:
				adapters.append(current)
			adapter_name = stripped[:-1].strip()
			if adapter_name.lower().startswith("адаптер"):
				adapter_name = re.sub(r"^Адаптер\s+", "", adapter_name, flags=re.IGNORECASE).strip()
			current = {
				"adapter": adapter_name,
				"description": "",
				"mac": "",
				"dhcp_enabled": "",
				"ipv4": "",
				"subnet": "",
				"gateway": "",
				"dhcp_server": "",
				"lease_obtained": "",
				"lease_expires": "",
				"dns": [],
			}
			continue

		if current is None:
			continue

		match = re.match(r"^(.+?)\s*(?:\.\s*){2,}:\s*(.*)$", stripped)
		if not match:
			if current["dns"] and re.match(r"^(?:[0-9a-fA-F:.]+%?\d*|[0-9.]+)$", stripped):
				current["dns"].append(stripped)
			continue

		label = re.sub(r"\s+", " ", match.group(1).strip()).lower()
		value = match.group(2).strip()
		value = re.sub(r"\(Основной\)|\(Preferred\)", "", value, flags=re.IGNORECASE).strip()

		field = {
			"описание": "description",
			"description": "description",
			"физический адрес": "mac",
			"physical address": "mac",
			"dhcp включен": "dhcp_enabled",
			"dhcp enabled": "dhcp_enabled",
			"ipv4-адрес": "ipv4",
			"ipv4 address": "ipv4",
			"маска подсети": "subnet",
			"subnet mask": "subnet",
			"основной шлюз": "gateway",
			"default gateway": "gateway",
			"dhcp-сервер": "dhcp_server",
			"dhcp server": "dhcp_server",
			"аренда получена": "lease_obtained",
			"lease obtained": "lease_obtained",
			"срок аренды истекает": "lease_expires",
			"lease expires": "lease_expires",
			"dns-серверы": "dns",
			"dns servers": "dns",
		}.get(label)

		if field == "dns":
			if value:
				current["dns"].append(value)
		elif field:
			current[field] = value

	if current:
		adapters.append(current)
	return adapters


def normalized_headers(headers):
	aliases = {
		"device": {"device", "device name", "name", "hostname", "имя", "имя устройства", "устройство", "название", "название устройства"},
		"ip": {"ip", "ip address", "ipv4", "ipv4 address", "ip-адрес", "ipv4-адрес", "адрес ip"},
		"mac": {"mac", "mac address", "mac-адрес", "physical address", "физический адрес"},
		"ssid": {"ssid", "wifi name", "wi-fi name", "network name", "имя сети", "название сети"},
		"bssid": {"bssid", "bssid address", "access point", "точка доступа"},
		"signal": {"signal", "signal %", "signal strength", "сигнал", "сигнал (%)", "уровень сигнала", "rssi"},
		"channel": {"channel", "канал"},
		"radio": {"radio", "radio type", "радио", "тип радио", "стандарт"},
		"authentication": {"authentication", "аутентификация", "тип проверки подлинности", "защита", "security"},
		"cipher": {"cipher", "encryption", "шифрование"},
		"wps": {"wps", "wps enabled", "wps available", "wps включен", "wps включён"},
		"band": {"band", "диапазон"},
		"frequency": {"frequency", "frequency (mhz)", "частота", "частота (мгц)"},
	}
	result = {}
	for header in headers:
		normalized = re.sub(r"\s+", " ", (header or "").replace("\ufeff", "").strip().lower())
		for field, names in aliases.items():
			if normalized in names:
				result[field] = header
				break
	return result


def read_csv_rows(path):
	with open(path, "rb") as csv_file:
		content = csv_file.read()
	text = None
	for encoding in ("utf-8-sig", "utf-16", "cp1251", "mbcs"):
		try:
			text = content.decode(encoding)
			break
		except UnicodeDecodeError:
			continue
	if text is None:
		raise ValueError("Не удалось определить кодировку CSV.")

	try:
		dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t")
	except csv.Error:
		dialect = csv.excel
	reader = csv.DictReader(io.StringIO(text, newline=""), dialect=dialect)
	return reader.fieldnames or [], list(reader)


def wifi_band(network):
	band_text = f"{network.get('band', '')} {network.get('frequency', '')}".lower()
	if re.search(r"(?:6\s*(?:ghz|ггц)|6000)", band_text):
		return "6 GHz"
	if re.search(r"(?:5\s*(?:ghz|ггц)|5000)", band_text):
		return "5 GHz"
	if re.search(r"(?:2[.,]4\s*(?:ghz|ггц)|2400)", band_text):
		return "2.4 GHz"

	frequency_match = re.search(r"\b(\d{4,5})\b", band_text)
	if frequency_match:
		frequency = int(frequency_match.group(1))
		if 2400 <= frequency < 2500:
			return "2.4 GHz"
		if 5000 <= frequency < 5925:
			return "5 GHz"
		if 5925 <= frequency <= 7125:
			return "6 GHz"

	channel_match = re.search(r"\d+", str(network.get("channel", "")))
	if not channel_match:
		return ""
	channel = int(channel_match.group())
	if 1 <= channel <= 14:
		return "2.4 GHz"
	if 32 <= channel <= 177:
		return "5 GHz"
	if 178 <= channel <= 233:
		return "6 GHz"
	return ""


def summarize_wifi_channels(networks):
	known_bands = ("2.4 GHz", "5 GHz", "6 GHz")
	channels_by_band = {band: [] for band in known_bands}
	for network in networks:
		band = wifi_band(network)
		channel_match = re.search(r"\d+", str(network.get("channel", "")))
		if band and channel_match:
			signal_match = re.search(r"\d+", str(network.get("signal", "")))
			signal_weight = max(0.1, min(1.0, int(signal_match.group()) / 100)) if signal_match else 0.5
			channels_by_band[band].append((int(channel_match.group()), signal_weight))

	summaries = []
	candidates_by_band = {
		"2.4 GHz": (1, 6, 11),
		"5 GHz": (36, 40, 44, 48, 149, 153, 157, 161),
		"6 GHz": (5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229),
	}
	for band in known_bands:
		channels = channels_by_band[band]
		if not channels:
			summaries.append(f"{band}: нет достоверных данных")
			continue
		candidates = candidates_by_band[band]
		best_channel = min(
			candidates,
			key=lambda candidate: sum(
				weight * max(0.0, 1.0 - abs(channel - candidate) / (5.0 if band == "2.4 GHz" else 4.0))
				for channel, weight in channels
			),
		)
		summaries.append(
			f"{band}: точек {len(channels)}, меньше всего соседних сетей на канале {best_channel}"
		)
	return "  |  ".join(summaries) + "  ·  оценка по каналу/сигналу, не измерение радиоэфира"


class WifiViewer:
	def __init__(self, root):
		self.root = root
		self.language = "ru"
		self._localized_widgets = {}
		self._localized_canvases = {}
		self._localized_tree_values = {}
		self._localized_tree_rows = {}
		self._localized_variables = {}
		self._applying_language = False
		self.root.title("Wi-Fi Local Map")
		self.min_width = 720
		self.min_height = 480
		self.default_size = (940, 620)
		if os.getenv("APPDATA"):
			config_root = os.getenv("APPDATA")
		elif platform.system() == "Darwin":
			config_root = os.path.join(os.path.expanduser("~"), "Library", "Application Support")
		else:
			config_root = os.getenv("XDG_CONFIG_HOME", os.path.join(os.path.expanduser("~"), ".config"))
		self.config_dir = os.path.join(config_root, "WiFiLocalMap")
		self.config_path = os.path.join(self.config_dir, "config.json")
		self.download_history_path = os.path.join(self.config_dir, "downloads.json")
		width, height = self.load_window_size()
		self.root.geometry(f"{width}x{height}")
		self.root.minsize(self.min_width, self.min_height)
		self.root.configure(bg=BG)
		self.root.protocol("WM_DELETE_WINDOW", self.close_application)
		self.devices = []
		self.networks = []
		self.interfaces = []
		self.router_info = {}
		self.wifi_scan_running = False
		self.wifi_auto_refresh_var = tk.BooleanVar(master=root, value=True)
		self.wifi_refresh_interval_var = tk.StringVar(master=root, value="5 с")
		self.wifi_refresh_job = None
		self.network_hosts = []
		self.hidden_hosts = []
		self.iot_devices = []
		self.iot_scan_requested = False
		self.network_subnet = ""
		self.vulnerability_scan_running = False
		self.hidden_scan_running = False
		self.network_scan_running = False
		self.wifi_details = {}
		self._tree_tooltip_job = None
		self._tree_tooltip_window = None
		self._tree_tooltip_target = None
		self.rain_offset = 0
		self.rain_job = None
		self.bandwidth_poll_job = None
		self.bandwidth_poll_running = False
		self.bandwidth_poll_result = queue.Queue()
		self._cli_commands = queue.Queue()
		self._ui_callbacks = queue.Queue()
		self._ui_callbacks_job = None
		self._ui_dispatch_stopped = False
		self._cli_stop = threading.Event()
		self._cli_poll_job = None
		self.terminal_window = None
		self.terminal_output = None
		self.terminal_entry = None
		self.terminal_command = None
		self.bandwidth_snapshot = None
		self.bandwidth_sampled_at = None
		self.bandwidth_samples = []
		self._arp_cache = {}
		self._arp_cache_time = 0
		self._hostname_cache = {}
		self._netbios_cache = {}
		self.bluetooth_devices = []
		self.bluetooth_running = False
		self.bluetooth_session = 0
		self.bluetooth_stop_event = None
		self.bluetooth_gatt_services = []
		self.netflow_socket = None
		self.netflow_stop_event = None
		self.netflow_session = 0
		self.netflow_running = False
		self.netflow_totals = {}
		self._style()
		self._build()
		self._load_download_history()
		self._ui_callbacks_job = self.root.after(25, self._poll_ui_callbacks)
		self.start_cli()
		self.bandwidth_poll_job = self.root.after(500, self._schedule_bandwidth_poll)
		self.wifi_refresh_job = self.root.after(500, self._schedule_wifi_refresh)

	def load_window_size(self):
		try:
			with open(self.config_path, "r", encoding="utf-8") as config_file:
				config = json.load(config_file)
			if config.get("language") in ("ru", "en"):
				self.language = config["language"]
			width = max(self.min_width, int(config.get("window_width", self.default_size[0])))
			height = max(self.min_height, int(config.get("window_height", self.default_size[1])))
			return min(width, self.root.winfo_screenwidth()), min(height, self.root.winfo_screenheight())
		except (OSError, json.JSONDecodeError, TypeError, ValueError):
			return self.default_size

	def save_window_size(self):
		try:
			width = max(self.min_width, self.root.winfo_width())
			height = max(self.min_height, self.root.winfo_height())
			os.makedirs(self.config_dir, exist_ok=True)
			with open(self.config_path, "w", encoding="utf-8") as config_file:
				json.dump(
					{"window_width": width, "window_height": height, "language": self.language},
					config_file,
					ensure_ascii=False,
					indent=2,
				)
		except (OSError, TypeError, ValueError):
			pass

	def _tr(self, text):
		if not isinstance(text, str) or self.language != "en":
			return text
		for source, translation in RU_EN_ITEMS:
			text = text.replace(source, translation)
		return text

	def _watch_localized_variable(self, widget):
		name = widget.cget("textvariable")
		if not name or name in self._localized_variables:
			return
		variable = tk.StringVar(master=self.root, name=name)
		self._localized_variables[name] = {
			"variable": variable,
			"source": variable.get(),
		}
		variable.trace_add(
			"write",
			lambda *_args, variable_name=name: self._localized_variable_changed(variable_name),
		)
		translated = self._tr(self._localized_variables[name]["source"])
		if translated != variable.get():
			self._applying_language = True
			variable.set(translated)
			self._applying_language = False

	def _localized_variable_changed(self, name):
		if self._applying_language:
			return
		entry = self._localized_variables[name]
		value = entry["variable"].get()
		source = EN_RU_EXACT.get(value, value)
		if self.language == "en" and source == value:
			for translation, original in EN_RU_ITEMS:
				source = source.replace(translation, original)
		entry["source"] = source
		translated = self._tr(source)
		if translated != source:
			self._applying_language = True
			entry["variable"].set(translated)
			self._applying_language = False

	def _translate_widget_tree(self, parent):
		widget = parent
		widget_key = str(widget)
		if "text" in widget.keys():
			source = self._localized_widgets.setdefault(widget_key, widget.cget("text"))
			translated = self._tr(source)
			if widget.cget("text") != translated:
				widget.configure(text=translated)

		widget_class = widget.winfo_class()
		if widget_class in ("Label", "TLabel", "TLabelframe", "TCheckbutton", "TButton", "Button"):
			self._watch_localized_variable(widget)
		elif widget_class == "TCombobox":
			self._watch_localized_variable(widget)
			values_key = (widget_key, "values")
			values = widget.cget("values")
			source_values = self._localized_tree_values.setdefault(
				values_key,
				tuple(self.root.tk.splitlist(values)) if isinstance(values, str) else tuple(values),
			)
			translated_values = tuple(self._tr(value) for value in source_values)
			widget.configure(values=translated_values)

		if widget_class == "TNotebook":
			for tab in widget.tabs():
				tab_key = (widget_key, tab)
				source = self._localized_tree_values.setdefault(
					tab_key,
					widget.tab(tab, "text"),
				)
				translated = self._tr(source)
				if widget.tab(tab, "text") != translated:
					widget.tab(tab, text=translated)
		elif widget_class == "Treeview":
			for column in widget["columns"]:
				heading_key = (widget_key, column)
				source = self._localized_tree_values.setdefault(
					heading_key,
					widget.heading(column, "text"),
				)
				translated = self._tr(source)
				if widget.heading(column, "text") != translated:
					widget.heading(column, text=translated)
			for item in widget.get_children():
				row_key = (widget_key, item)
				source_values = self._localized_tree_rows.setdefault(
					row_key,
					tuple(widget.item(item, "values")),
				)
				translated_values = tuple(self._tr(value) for value in source_values)
				if tuple(widget.item(item, "values")) != translated_values:
					widget.item(item, values=translated_values)
		elif widget_class == "Canvas":
			for item in widget.find_all():
				if widget.type(item) != "text":
					continue
				item_key = (widget_key, item)
				source = self._localized_canvases.setdefault(item_key, widget.itemcget(item, "text"))
				translated = self._tr(source)
				if widget.itemcget(item, "text") != translated:
					widget.itemconfigure(item, text=translated)

		for child in widget.winfo_children():
			self._translate_widget_tree(child)

	def _set_widget_text(self, widget, text, **options):
		self._localized_widgets[str(widget)] = text
		widget.configure(text=self._tr(text), **options)

	def _show_message(self, kind, title, message, parent=None):
		show = messagebox.showerror if kind == "error" else messagebox.showinfo
		show(self._tr(title), self._tr(str(message)), parent=parent or self.root)

	def _file_dialog(self, dialog, **options):
		if "title" in options:
			options["title"] = self._tr(options["title"])
		if "filetypes" in options:
			options["filetypes"] = tuple(
				(self._tr(label), pattern)
				for label, pattern in options["filetypes"]
			)
		return dialog(**options)

	def toggle_language(self):
		self.language = "en" if self.language == "ru" else "ru"
		self._applying_language = True
		for entry in self._localized_variables.values():
			entry["variable"].set(self._tr(entry["source"]))
		self._applying_language = False
		self._translate_widget_tree(self.root)
		if self.terminal_window is not None and self.terminal_window.winfo_exists():
			self._translate_widget_tree(self.terminal_window)
			self.terminal_window.title(self._tr("Терминал системы"))
		self.language_button.configure(text="EN" if self.language == "ru" else "RU")
		self.save_window_size()

	def toggle_terminal(self):
		if self.terminal_window is None or not self.terminal_window.winfo_exists():
			self._build_terminal_window()
		if self.terminal_window.state() == "withdrawn":
			self.terminal_window.deiconify()
		self.terminal_window.lift()
		self.terminal_entry.focus_set()

	def _build_terminal_window(self):
		window = tk.Toplevel(self.root)
		self.terminal_window = window
		window.title("Терминал системы")
		window.geometry("760x480")
		window.minsize(560, 360)
		window.configure(bg=BG)
		window.protocol("WM_DELETE_WINDOW", window.withdraw)

		header = ttk.Frame(window, padding=(18, 14, 18, 10))
		header.pack(fill="x")
		ttk.Label(header, text="NET.SHELL // LOCAL CONTROL", style="Title.TLabel").pack(side="left")
		ttk.Label(header, text="Локальные команды приложения", style="Muted.TLabel").pack(side="right")

		panel = ttk.Frame(window, style="Panel.TFrame", padding=1)
		panel.pack(fill="both", expand=True, padx=18, pady=(0, 10))
		self.terminal_output = tk.Text(
			panel,
			bg=PANEL,
			fg=CYAN,
			insertbackground=ACCENT,
			selectbackground="#183A43",
			font=("Consolas", 10),
			wrap="word",
			state="disabled",
			borderwidth=0,
			padx=12,
			pady=10,
		)
		scrollbar = ttk.Scrollbar(panel, orient="vertical", command=self.terminal_output.yview)
		self.terminal_output.configure(yscrollcommand=scrollbar.set)
		self.terminal_output.pack(side="left", fill="both", expand=True)
		scrollbar.pack(side="right", fill="y")
		self.terminal_output.tag_configure("prompt", foreground=ACCENT)
		self.terminal_output.tag_configure("error", foreground=MAGENTA)

		command_row = ttk.Frame(window, padding=(18, 0, 18, 16))
		command_row.pack(fill="x")
		self.terminal_command = tk.StringVar(master=window)
		self.terminal_entry = ttk.Entry(command_row, textvariable=self.terminal_command)
		self.terminal_entry.pack(side="left", fill="x", expand=True)
		self.terminal_entry.bind("<Return>", self._submit_terminal_command)
		self.terminal_run_button = ttk.Button(
			command_row,
			text="Выполнить",
			style="Accent.TButton",
			command=self._submit_terminal_command,
		)
		self.terminal_run_button.pack(side="left", padx=(8, 0))
		self._translate_widget_tree(window)
		self._append_terminal_output(
			self._tr("Введите help, чтобы увидеть список доступных команд.") + "\n"
		)

	def _append_terminal_output(self, text, tag=None):
		if self.terminal_window is None or not self.terminal_window.winfo_exists():
			return
		self.terminal_output.configure(state="normal")
		self.terminal_output.insert("end", text, tag)
		self.terminal_output.see("end")
		self.terminal_output.configure(state="disabled")

	def _submit_terminal_command(self, _event=None):
		command = self.terminal_command.get().strip()
		if not command:
			return "break"
		self.terminal_command.set("")
		self._append_terminal_output(f"> {command}\n", "prompt")
		output = io.StringIO()
		try:
			with contextlib.redirect_stdout(output):
				self._run_cli_command(command)
		except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, tk.TclError) as error:
			print(self._tr(f"Ошибка команды: {error}"), file=output)
		result = output.getvalue()
		if result:
			self._append_terminal_output(result if result.endswith("\n") else result + "\n")
		return "break"

	def _post_to_ui(self, callback):
		if not self._ui_dispatch_stopped:
			self._ui_callbacks.put(callback)

	def _poll_ui_callbacks(self):
		self._ui_callbacks_job = None
		if self._ui_dispatch_stopped:
			return
		try:
			while True:
				try:
					callback = self._ui_callbacks.get_nowait()
				except queue.Empty:
					break
				callback()
		finally:
			if not self._ui_dispatch_stopped:
				self._ui_callbacks_job = self.root.after(25, self._poll_ui_callbacks)

	def start_cli(self):
		if not sys.stdin or not sys.stdin.isatty():
			return
		print(self._tr("Wi-Fi Local Map — терминальное управление активно."))
		print(self._tr("Введите help для списка команд."))
		threading.Thread(target=self._cli_input_worker, daemon=True).start()
		self._cli_poll_job = self.root.after(100, self._poll_cli_commands)

	def _cli_input_worker(self):
		while not self._cli_stop.is_set():
			try:
				command = input("wifimap> ")
			except (EOFError, KeyboardInterrupt):
				self._cli_commands.put("exit")
				return
			self._cli_commands.put(command)
			if command.strip().lower() in ("exit", "quit", "выход"):
				return

	def _poll_cli_commands(self):
		if self._cli_stop.is_set():
			self._cli_poll_job = None
			return
		try:
			command = self._cli_commands.get_nowait()
		except queue.Empty:
			self._cli_poll_job = self.root.after(100, self._poll_cli_commands)
			return
		try:
			self._run_cli_command(command)
		except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, tk.TclError) as error:
			print(self._tr(f"Ошибка команды: {error}"))
		if not self._cli_stop.is_set():
			self._cli_poll_job = self.root.after(100, self._poll_cli_commands)

	def _cli_print_table(self, heading, rows):
		rows = list(rows)
		print(self._tr(heading))
		if not rows:
			print(self._tr("Нет данных"))
			return
		for row in rows:
			print(" | ".join(str(value) for value in row))

	def _run_cli_command(self, command_line):
		parts = command_line.strip().split()
		if not parts:
			return
		command = parts[0].lower()
		aliases = {
			"скан": "scan",
			"сканировать": "scan",
			"список": "list",
			"показать": "show",
			"импорт": "import",
			"экспорт": "export",
			"старт": "start",
			"стоп": "stop",
			"аудит": "audit",
			"скрытые": "hidden",
		}
		args = [aliases.get(part.lower(), part.lower()) for part in parts[1:]]
		if command in ("help", "помощь", "?"):
			for line in (
				"status                 — текущий статус",
				"wifi scan|list|import|export",
				"interfaces scan|list",
				"router scan|show",
				"network scan|list|export",
				"iot scan|list",
				"security audit|hidden|export",
				"ble start|stop|list|export",
				"netflow start [IP] [UDP-порт]|stop|list|export",
				"wol MAC-адрес",
				"lang ru|en             — переключить язык",
				"gui                    — показать окно",
				"exit                   — закрыть приложение",
			):
				print(self._tr(line))
			return
		if command in ("exit", "quit", "выход"):
			self.close_application()
			return
		if command in ("status", "статус"):
			print(self._tr(f"Статус: {self.status.get()}"))
			print(self._tr(f"Сети Wi-Fi: {len(self.networks)} · интерфейсы: {len(self.interfaces)} · клиенты роутера: {len(self.devices)}"))
			print(self._tr(f"Узлы локальной сети: {len(self.network_hosts)} · IoT: {len(self.iot_devices)} · BLE: {len(self.bluetooth_devices)}"))
			return
		if command in ("gui", "open"):
			self.root.deiconify()
			self.root.lift()
			print(self._tr("Графическое окно открыто."))
			return
		if command in ("lang", "язык"):
			if len(args) != 1 or args[0] not in ("ru", "en"):
				print(self._tr("Использование: lang ru|en"))
				return
			if self.language != args[0]:
				self.toggle_language()
			print(self._tr(f"Язык интерфейса: {self.language}"))
			return

		subcommand = args[0] if args else ""
		if command in ("wifi", "wi-fi", "вайфай", "сети"):
			if subcommand == "scan":
				self.scan_wifi()
				print(self._tr("Сканирование Wi-Fi запущено."))
			elif subcommand == "list":
				self._cli_print_table("Сети Wi-Fi:", (
					(network.get("ssid", ""), network.get("bssid", ""), network.get("signal", ""), network.get("channel", ""))
					for network in self.networks
				))
			elif subcommand == "import":
				self.import_csv()
			elif subcommand == "export":
				self.export_wifi()
			else:
				print(self._tr("Использование: wifi scan|list|import|export"))
			return

		if command in ("interfaces", "interface", "интерфейсы"):
			if subcommand == "scan":
				self.scan_interfaces()
				print(self._tr("Сканирование интерфейсов завершено."))
			elif subcommand == "list":
				self._cli_print_table("Интерфейсы:", (
					(interface.get("name", ""), interface.get("description", ""), interface.get("state", ""), interface.get("ssid", ""))
					for interface in self.interfaces
				))
			else:
				print(self._tr("Использование: interfaces scan|list"))
			return

		if command in ("router", "роутер"):
			if subcommand == "scan":
				self.scan_router()
				print(self._tr("Данные роутера обновлены."))
			elif subcommand == "show":
				self._cli_print_table("Данные роутера:", (
					(key, ", ".join(value) if isinstance(value, list) else value)
					for key, value in self.router_info.items()
				))
			else:
				print(self._tr("Использование: router scan|show"))
			return

		if command in ("network", "сеть"):
			if subcommand == "scan":
				self.scan_network()
				print(self._tr("Сканирование локальной сети запущено."))
			elif subcommand == "list":
				self._cli_print_table("Узлы локальной сети:", (
					(device.get("ip", ""), device.get("mac", ""), device.get("hostname", ""), device.get("status", ""))
					for device in self.network_hosts
				))
			elif subcommand == "export":
				self.export_network()
			else:
				print(self._tr("Использование: network scan|list|export"))
			return

		if command in ("iot", "иот"):
			if subcommand == "scan":
				self.scan_iot_devices()
				print(self._tr("Поиск IoT-устройств запущен."))
			elif subcommand == "list":
				self._cli_print_table("IoT:", (
					(device.get("ip", ""), device.get("hostname", ""), device.get("category", ""), device.get("confidence", ""))
					for device in self.iot_devices
				))
			else:
				print(self._tr("Использование: iot scan|list"))
			return

		if command in ("security", "безопасность"):
			if subcommand == "audit":
				self.run_security_audit()
				print(self._tr("Аудит безопасности запущен."))
			elif subcommand == "hidden":
				self.scan_hidden_devices()
				print(self._tr("Поиск скрытых устройств запущен."))
			elif subcommand == "export":
				self.export_security()
			else:
				print(self._tr("Использование: security audit|hidden|export"))
			return

		if command in ("ble", "блютуз"):
			if subcommand == "start":
				self.start_bluetooth_scan()
			elif subcommand == "stop":
				self.stop_bluetooth_scan()
			elif subcommand == "list":
				self._cli_print_table("BLE:", (
					(device.get("address", ""), device.get("name", ""), device.get("rssi", ""), device.get("company", ""))
					for device in self.bluetooth_devices
				))
			elif subcommand == "export":
				self.export_bluetooth()
			else:
				print(self._tr("Использование: ble start|stop|list|export"))
			return

		if command == "netflow":
			if subcommand == "start":
				if len(args) > 1:
					self.netflow_source_value.set(parts[2])
				if len(args) > 2:
					self.netflow_port_value.set(parts[3])
				self.start_netflow()
			elif subcommand == "stop":
				self.stop_netflow()
			elif subcommand == "list":
				self._cli_print_table("NetFlow:", (
					(protocol, values.get("flows", 0), values.get("bytes", 0))
					for protocol, values in self.netflow_totals.items()
				))
			elif subcommand == "export":
				self.export_table("netflow_v9", self.netflow_tree)
			else:
				print(self._tr("Использование: netflow start [IP-экспортера] [UDP-порт]|stop|list|export"))
			return

		if command == "wol":
			if len(parts) != 2:
				print(self._tr("Использование: wol MAC-адрес"))
				return
			self.wol_mac_value.set(parts[1])
			self.send_wol()
			return

		print(self._tr(f"Неизвестная команда: {parts[0]}. Введите help."))

	def close_application(self):
		self._cli_stop.set()
		self._ui_dispatch_stopped = True
		if self._ui_callbacks_job is not None:
			try:
				self.root.after_cancel(self._ui_callbacks_job)
			except tk.TclError:
				pass
			self._ui_callbacks_job = None
		if self._cli_poll_job is not None:
			try:
				self.root.after_cancel(self._cli_poll_job)
			except tk.TclError:
				pass
			self._cli_poll_job = None
		if self.terminal_window is not None:
			try:
				self.terminal_window.destroy()
			except tk.TclError:
				pass
		self.save_window_size()
		if getattr(self, "rain_job", None):
			self.root.after_cancel(self.rain_job)
		if self.bandwidth_poll_job is not None:
			self.root.after_cancel(self.bandwidth_poll_job)
		if self.wifi_refresh_job is not None:
			self.root.after_cancel(self.wifi_refresh_job)
		self.stop_bluetooth_scan()
		self.stop_netflow()
		self.root.destroy()

	def open_window_settings(self):
		window = tk.Toplevel(self.root)
		window.title(self._tr("Настройки окна"))
		available_width = max(420, min(520, self.root.winfo_screenwidth() - 40))
		available_height = max(300, min(380, self.root.winfo_screenheight() - 40))
		window.geometry(f"{available_width}x{available_height}")
		window.minsize(420, 300)
		window.maxsize(self.root.winfo_screenwidth(), self.root.winfo_screenheight())
		window.transient(self.root)
		window.grab_set()
		window.configure(bg=BG)

		frame = ttk.Frame(window, padding=24)
		frame.pack(fill="both", expand=True)
		ttk.Label(frame, text="РАЗМЕР ОКНА", style="Title.TLabel").pack(anchor="w")
		ttk.Label(frame, text="Минимум: 720 × 480. Размер сохраняется автоматически.", style="Muted.TLabel").pack(anchor="w", pady=(4, 18))

		fields = ttk.Frame(frame)
		fields.pack(fill="x")
		width_value = tk.StringVar(value=str(self.root.winfo_width()))
		height_value = tk.StringVar(value=str(self.root.winfo_height()))
		for label, variable in (("Ширина", width_value), ("Высота", height_value)):
			row = ttk.Frame(fields)
			row.pack(fill="x", pady=5)
			ttk.Label(row, text=label, width=12).pack(side="left")
			ttk.Spinbox(row, from_=720, to=7680, textvariable=variable, width=10).pack(side="left")

		presets = ttk.Frame(frame)
		presets.pack(fill="x", pady=(14, 18))
		for label, width, height in (("Стандарт", 940, 620), ("HD", 1280, 720), ("Широкий", 1600, 900)):
			def apply_preset(value_width=width, value_height=height):
				width_value.set(str(value_width))
				height_value.set(str(value_height))
			ttk.Button(presets, text=label, command=apply_preset).pack(side="left", padx=(0, 8))

		def apply_size():
			try:
				width = int(width_value.get())
				height = int(height_value.get())
				if width < self.min_width or height < self.min_height:
					raise ValueError
				width = min(width, self.root.winfo_screenwidth())
				height = min(height, self.root.winfo_screenheight())
				self.root.geometry(f"{width}x{height}")
				self.save_window_size()
				window.destroy()
			except (TypeError, ValueError):
				self._show_message("error", "Некорректный размер", "Укажите целые размеры шире минимума 720 × 480.", parent=window)

		def reset_size():
			width_value.set(str(self.default_size[0]))
			height_value.set(str(self.default_size[1]))

		actions = ttk.Frame(frame)
		actions.pack(fill="x")
		ttk.Button(actions, text="Сбросить", command=reset_size).pack(side="left")
		ttk.Button(actions, text="Применить", style="Accent.TButton", command=apply_size).pack(side="right")
		self._translate_widget_tree(window)

	def _style(self):
		style = ttk.Style()
		style.theme_use("clam")
		style.configure("TFrame", background=BG)
		style.configure("Panel.TFrame", background=PANEL)
		style.configure("TLabel", background=BG, foreground=FG, font=HUD_FONT)
		style.configure("Title.TLabel", font=("Arial Black", 22, "bold"), foreground=ACCENT)
		style.configure("Muted.TLabel", foreground=MUTED, font=("Consolas", 8, "bold"))
		style.configure("Section.TLabel", foreground=FG, font=("Arial Black", 10, "bold"))
		style.configure("Metric.TLabel", foreground=ACCENT, background=PANEL, font=("JetBrains Mono", 20, "bold"))
		style.configure("MetricCaption.TLabel", foreground=MUTED, background=PANEL, font=("JetBrains Mono", 8, "bold"))
		style.configure("TButton", font=HUD_FONT, padding=(14, 9), background=PANEL_ALT, foreground=CYAN, bordercolor=CYAN, borderwidth=1, relief="flat")
		style.map("TButton", background=[("active", "#172B33"), ("disabled", "#171924")], foreground=[("disabled", "#59657A")], bordercolor=[("active", ACCENT)])
		style.configure("Accent.TButton", background=ACCENT, foreground="#05050A", bordercolor=ACCENT, font=("Consolas", 9, "bold"))
		style.map("Accent.TButton", background=[("active", CYAN)], foreground=[("active", "#05050A")], bordercolor=[("active", CYAN)])
		style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0))
		style.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(18, 11), font=("Consolas", 9, "bold"))
		style.map("TNotebook.Tab", background=[("selected", ACCENT), ("active", PANEL_ALT)], foreground=[("selected", "#05050A"), ("active", CYAN)])
		style.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=FG, rowheight=38, borderwidth=0, font=("Consolas", 9))
		style.configure("Treeview.Heading", background="#0D2630", foreground=CYAN, font=("Consolas", 9, "bold"), padding=(12, 10), relief="flat")
		style.map("Treeview", background=[("selected", "#183A43")], foreground=[("selected", ACCENT)])
		style.configure("Vertical.TScrollbar", background="#173B46", troughcolor=BG_ALT, bordercolor=BG, arrowcolor=CYAN)
		style.configure("Horizontal.TScrollbar", background="#173B46", troughcolor=BG_ALT, bordercolor=BG, arrowcolor=CYAN)
		style.configure("TEntry", fieldbackground=PANEL, foreground=FG, insertcolor=CYAN, bordercolor=BORDER)
		style.configure("TCombobox", fieldbackground=PANEL, foreground=FG, selectbackground=CYAN, selectforeground="#05050A", bordercolor=BORDER, arrowcolor=CYAN)
		style.configure("TSpinbox", fieldbackground=PANEL, foreground=FG, insertcolor=CYAN, bordercolor=BORDER, arrowcolor=CYAN)

	def _build(self):
		header = ttk.Frame(self.root, padding=(28, 22, 28, 14))
		header.pack(fill="x")
		title_column = ttk.Frame(header)
		title_column.pack(side="left", fill="x", expand=True)
		ttk.Label(title_column, text="// NIGHT CITY // LOCAL_NET", style="Title.TLabel").pack(anchor="w")
		ttk.Label(title_column, text="CYBERNETIC HUD  //  NODE SURVEILLANCE  //  2077", style="Muted.TLabel").pack(anchor="w", pady=(3, 0))

		self.health_label = tk.StringVar(value="SYSTEM READY")
		settings_button = ttk.Button(header, text="РАЗМЕР ОКНА", command=self.open_window_settings)
		settings_button.pack(side="right", padx=(10, 0))
		self.terminal_button = ttk.Button(header, text="ТЕРМИНАЛ", command=self.toggle_terminal)
		self.terminal_button.pack(side="right", padx=(10, 0))
		self.language_button = ttk.Button(header, text="EN", command=self.toggle_language)
		self.language_button.pack(side="right", padx=(10, 0))
		status = tk.Canvas(header, width=210, height=44, bg=BG, highlightthickness=0)
		status.pack(side="right")
		status.create_polygon(14, 2, 208, 2, 208, 30, 196, 42, 2, 42, 2, 14, outline=ACCENT, fill=ACCENT_SOFT, width=1)
		status_health = tk.Label(status, textvariable=self.health_label, background=ACCENT_SOFT, foreground=ACCENT,
								 font=HUD_FONT)
		status.create_window(105, 22, window=status_health)
		status.create_text(196, 36, text="ID: 894-X", fill=MUTED, font=("Consolas", 6, "bold"), anchor="e")

		metrics = ttk.Frame(self.root, padding=(28, 0, 28, 14))
		metrics.pack(fill="x")
		self.network_metric = tk.StringVar(value="0")
		self.interface_metric = tk.StringVar(value="0")
		self.device_metric = tk.StringVar(value="0")
		self._metric_card(metrics, "Сети вокруг", self.network_metric)
		self._metric_card(metrics, "Адаптеры", self.interface_metric)
		self._metric_card(metrics, "Клиенты", self.device_metric)

		self.tabs = ttk.Notebook(self.root)
		self.tabs.pack(fill="both", expand=True, padx=28, pady=(0, 12))
		wifi_tab = ttk.Frame(self.tabs, padding=16)
		devices_tab = ttk.Frame(self.tabs, padding=16)
		interfaces_tab = ttk.Frame(self.tabs, padding=16)
		router_tab = ttk.Frame(self.tabs, padding=16)
		lan_tab = ttk.Frame(self.tabs, padding=16)
		security_tab = ttk.Frame(self.tabs, padding=16)
		iot_tab = ttk.Frame(self.tabs, padding=16)
		bluetooth_tab = ttk.Frame(self.tabs, padding=16)
		monitor_tab = ttk.Frame(self.tabs, padding=16)
		downloads_tab = ttk.Frame(self.tabs, padding=16)
		self.tabs.add(wifi_tab, text="Wi-Fi сети")
		self.tabs.add(devices_tab, text="Клиенты роутера")
		self.tabs.add(interfaces_tab, text="Интерфейсы")
		self.tabs.add(router_tab, text="Роутер")
		self.tabs.add(lan_tab, text="Сеть")
		self.tabs.add(security_tab, text="Безопасность")
		self.tabs.add(iot_tab, text="IoT")
		self.tabs.add(bluetooth_tab, text="Bluetooth / BLE")
		self.tabs.add(monitor_tab, text="Мониторинг")
		self.tabs.add(downloads_tab, text="Скачанные файлы")

		wifi_actions = ttk.Frame(wifi_tab)
		wifi_actions.pack(fill="x", pady=(0, 12))
		self.scan_wifi_button = ttk.Button(wifi_actions, text="Обновить список сетей", style="Accent.TButton", command=self.scan_wifi)
		self.scan_wifi_button.pack(side="left")
		ttk.Checkbutton(
			wifi_actions,
			text="Автообновление",
			variable=self.wifi_auto_refresh_var,
			command=self._reset_wifi_refresh_schedule,
		).pack(side="left", padx=(12, 4))
		ttk.Label(wifi_actions, text="каждые").pack(side="left")
		self.wifi_refresh_interval = ttk.Combobox(
			wifi_actions,
			textvariable=self.wifi_refresh_interval_var,
			values=("5 с", "10 с", "30 с", "60 с"),
			state="readonly",
			width=5,
		)
		self.wifi_refresh_interval.pack(side="left", padx=(4, 12))
		self.wifi_refresh_interval.bind("<<ComboboxSelected>>", lambda _event: self._reset_wifi_refresh_schedule())
		ttk.Button(wifi_actions, text="Экспорт всей информации", command=self.export_wifi).pack(side="left", padx=8)
		ttk.Label(wifi_actions, text="Показываются точки доступа, не подключённые к ним устройства", style="Muted.TLabel").pack(side="left", padx=14)
		wifi_export_actions = ttk.Frame(wifi_tab)
		wifi_export_actions.pack(fill="x", pady=(0, 12))
		ttk.Button(wifi_export_actions, text="Импортировать CSV Wi-Fi", command=self.import_csv, style="Accent.TButton").pack(side="left", padx=(0, 8))
		ttk.Button(wifi_export_actions, text="Сохранить вывод CSV/TXT", command=lambda: self.export_table("wifi", self.wifi_tree)).pack(side="left")
		self.channel_summary = tk.StringVar(value="Сначала выполните сканирование Wi-Fi или импортируйте CSV.")
		channel_summary_label = ttk.Label(wifi_tab, textvariable=self.channel_summary, style="Muted.TLabel")
		channel_summary_label.pack(anchor="w", fill="x", pady=(0, 10))
		wifi_tab.bind(
			"<Configure>",
			lambda event: channel_summary_label.configure(wraplength=max(320, event.width - 40)),
			add="+",
		)
		self.wifi_tree = self._make_tree(wifi_tab, (
			("ssid", "SSID", 220),
			("bssid", "BSSID", 150),
			("signal", "Сигнал", 90),
			("channel", "Канал", 70),
			("radio", "Радио", 90),
			("band", "Диапазон", 100),
			("frequency", "Частота", 100),
			("authentication", "Аутентификация", 150),
			("cipher", "Шифрование", 100),
			("security_assessment", "Оценка защиты", 180),
		))
		for tag, color in (
			("signal_excellent", "#33FF99"),
			("signal_good", CYAN),
			("signal_fair", ACCENT),
			("signal_weak", MAGENTA),
			("security_weak", "#30151B"),
			("security_secure", "#102B25"),
		):
			self.wifi_tree.tag_configure(tag, foreground=color) if tag.startswith("signal_") else self.wifi_tree.tag_configure(tag, background=color)

		device_actions = ttk.Frame(devices_tab)
		device_actions.pack(fill="x", pady=(0, 12))
		ttk.Button(device_actions, text="Импортировать CSV роутера", style="Accent.TButton", command=self.import_csv).pack(side="left")
		ttk.Button(device_actions, text="Открыть карту сети", command=self.open_graph).pack(side="left", padx=8)
		ttk.Button(device_actions, text="Сохранить вывод CSV/TXT", command=lambda: self.export_table("router_clients", self.device_tree)).pack(side="left")
		ttk.Label(devices_tab, text="Импортируйте список клиентов с роутера, которым вы управляете. Поддерживаются столбцы device/name, ip, mac; также русские названия.", style="Muted.TLabel", wraplength=800).pack(anchor="w", pady=(0, 12))
		self.device_tree = self._make_tree(devices_tab, (("device", "Устройство", 260), ("ip", "IP-адрес", 190), ("mac", "MAC-адрес", 220), ("band", "Диапазон", 120)))

		interface_actions = ttk.Frame(interfaces_tab)
		interface_actions.pack(fill="x", pady=(0, 12))
		ttk.Button(interface_actions, text="Обновить интерфейсы", style="Accent.TButton", command=self.scan_interfaces).pack(side="left")
		ttk.Button(interface_actions, text="Сохранить вывод CSV/TXT", command=lambda: self.export_table("interfaces", self.interface_tree)).pack(side="left", padx=8)
		ttk.Label(interface_actions, text="Состояние беспроводных адаптеров и параметры активного подключения", style="Muted.TLabel").pack(side="left", padx=14)
		self.interface_tree = self._make_tree(interfaces_tab, (
			("name", "Интерфейс", 150),
			("description", "Адаптер", 220),
			("mac", "MAC", 150),
			("state", "Состояние", 100),
			("ssid", "SSID", 160),
			("bssid", "BSSID", 150),
			("channel", "Канал", 70),
			("signal", "Сигнал", 80),
		))

		router_actions = ttk.Frame(router_tab)
		router_actions.pack(fill="x", pady=(0, 12))
		ttk.Button(router_actions, text="Обновить данные роутера", style="Accent.TButton", command=self._scan_router_from_ui).pack(side="left")
		ttk.Button(router_actions, text="Сохранить вывод CSV/TXT", command=lambda: self.export_table("router", self.router_tree)).pack(side="left", padx=8)
		ttk.Label(router_actions, text="Параметры текущего сетевого шлюза", style="Muted.TLabel").pack(side="left", padx=14)
		self.router_tree = self._make_tree(router_tab, (("parameter", "Параметр", 220), ("value", "Значение", 480)))

		lan_actions = ttk.Frame(lan_tab)
		lan_actions.pack(fill="x", pady=(0, 12))
		self.scan_network_button = ttk.Button(lan_actions, text="Сканировать локальную сеть", style="Accent.TButton", command=self.scan_network)
		self.scan_network_button.pack(side="left")
		ttk.Button(lan_actions, text="Экспорт списка сети", command=self.export_network).pack(side="left", padx=8)
		self.scan_vulnerability_button = ttk.Button(lan_actions, text="Сканировать уязвимости", command=self.scan_vulnerabilities)
		self.scan_vulnerability_button.pack(side="left", padx=8)
		self.subnet_label = tk.StringVar(value="Подсеть определяется автоматически")
		ttk.Label(lan_actions, textvariable=self.subnet_label, style="Muted.TLabel").pack(side="left", padx=14)
		self.scan_range_value = tk.StringVar()
		scan_options = ttk.Frame(lan_tab)
		scan_options.pack(fill="x", pady=(0, 12))
		scan_range_row = ttk.Frame(scan_options)
		scan_range_row.pack(fill="x")
		ttk.Label(scan_range_row, text="CIDR локальной сети:", style="Muted.TLabel").pack(side="left", padx=(0, 6))
		ttk.Entry(scan_range_row, textvariable=self.scan_range_value, width=20).pack(side="left")
		ttk.Label(scan_range_row, text="В подсети адаптера, максимум 256 адресов", style="Muted.TLabel").pack(side="left", padx=8)
		scan_tools_row = ttk.Frame(scan_options)
		scan_tools_row.pack(fill="x", pady=(6, 0))
		self.trace_route_button = ttk.Button(scan_tools_row, text="Трассировка выбранного IP", command=self.trace_selected_route)
		self.trace_route_button.pack(side="left", padx=(0, 8))
		ttk.Button(scan_tools_row, text="Карта локальной сети", command=self.open_network_graph).pack(side="left")
		lan_export_actions = ttk.Frame(lan_tab)
		lan_export_actions.pack(fill="x", pady=(0, 12))
		ttk.Button(lan_export_actions, text="Сохранить вывод CSV/TXT", command=lambda: self.export_table("local_network", self.network_tree)).pack(side="left")
		self.network_tree = self._make_tree(lan_tab, (
			("ip", "IP-адрес", 130),
			("mac", "MAC-адрес", 150),
			("hostname", "DNS-имя", 170),
			("netbios_name", "NetBIOS", 140),
			("status", "Статус", 110),
			("latency", "Задержка", 100),
			("source", "Обнаружен через", 130),
			("vendor", "Производитель", 150),
			("role", "Определённый тип", 180),
			("confidence", "Уверенность", 110),
			("findings", "Основание", 260),
		))

		security_actions = ttk.Frame(security_tab)
		security_actions.pack(fill="x", pady=(0, 12))
		self.security_audit_button = ttk.Button(security_actions, text="Запустить полный аудит", style="Accent.TButton", command=self.run_security_audit)
		self.security_audit_button.pack(side="left")
		self.hidden_scan_button = ttk.Button(security_actions, text="Поиск скрытых устройств", command=self.scan_hidden_devices)
		self.hidden_scan_button.pack(side="left", padx=8)
		ttk.Button(security_actions, text="Экспорт отчёта", command=self.export_security).pack(side="left", padx=8)
		ttk.Button(security_actions, text="Сохранить вывод CSV/TXT", command=lambda: self.export_table("security", self.hidden_tree)).pack(side="left", padx=8)

		self.security_summary = tk.StringVar(value="Аудит ещё не выполнялся")
		ttk.Label(security_tab, textvariable=self.security_summary, style="Section.TLabel").pack(anchor="w", pady=(0, 12))
		self.hidden_tree = self._make_tree(security_tab, (
			("ip", "IP-адрес", 130),
			("mac", "MAC-адрес", 150),
			("source", "Источник", 120),
			("visibility", "Видимость", 180),
			("vendor", "Производитель", 150),
			("risk", "Риск", 100),
			("details", "Почему подозрительно", 280),
		))

		iot_actions = ttk.Frame(iot_tab)
		iot_actions.pack(fill="x", pady=(0, 12))
		self.iot_scan_button = ttk.Button(iot_actions, text="Искать IoT в локальной сети", style="Accent.TButton", command=self.scan_iot_devices)
		self.iot_scan_button.pack(side="left")
		ttk.Button(iot_actions, text="Сохранить вывод CSV/TXT", command=lambda: self.export_table("iot", self.iot_tree)).pack(side="left", padx=8)
		self.iot_summary = tk.StringVar(value="Сначала выполните поиск в своей локальной сети")
		ttk.Label(iot_tab, textvariable=self.iot_summary, style="Section.TLabel").pack(anchor="w", pady=(0, 12))
		self.iot_tree = self._make_tree(iot_tab, (
			("ip", "IP-адрес", 130),
			("hostname", "Имя устройства", 180),
			("mac", "MAC-адрес", 160),
			("vendor", "Производитель", 150),
			("category", "Категория", 210),
			("confidence", "Уверенность", 120),
			("evidence", "Основание", 260),
		))

		bluetooth_actions = ttk.Frame(bluetooth_tab)
		bluetooth_actions.pack(fill="x", pady=(0, 12))
		self.bluetooth_start_button = ttk.Button(
			bluetooth_actions,
			text="Начать BLE-сканирование",
			style="Accent.TButton",
			command=self.start_bluetooth_scan,
		)
		self.bluetooth_start_button.pack(side="left")
		ttk.Button(bluetooth_actions, text="Остановить", command=self.stop_bluetooth_scan).pack(side="left", padx=8)
		ttk.Button(bluetooth_actions, text="Аудит GATT", command=self.audit_selected_gatt).pack(side="left", padx=8)
		ttk.Button(bluetooth_actions, text="Экспорт отчёта", command=self.export_bluetooth).pack(side="left", padx=8)
		self.bluetooth_status = tk.StringVar(value="BLE-модуль остановлен")
		ttk.Label(bluetooth_tab, textvariable=self.bluetooth_status, style="Section.TLabel").pack(anchor="w", pady=(0, 12))

		bluetooth_content = ttk.Panedwindow(bluetooth_tab, orient="horizontal")
		bluetooth_content.pack(fill="both", expand=True)
		bluetooth_left = ttk.Frame(bluetooth_content, style="Panel.TFrame", padding=8)
		bluetooth_right = ttk.Frame(bluetooth_content, style="Panel.TFrame", padding=8)
		bluetooth_content.add(bluetooth_left, weight=3)
		bluetooth_content.add(bluetooth_right, weight=2)

		self.bluetooth_radar = tk.Canvas(bluetooth_left, bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
		self.bluetooth_radar.pack(fill="both", expand=True)
		self.bluetooth_radar.bind("<Configure>", lambda _event: self.draw_bluetooth_radar())

		self.bluetooth_ad_table = self._make_tree(bluetooth_right, (
			("address", "BLE ADDRESS", 180),
			("address_type", "ТИП АДРЕСА", 180),
			("name", "ИМЯ", 150),
			("rssi", "RSSI", 110),
			("company", "ПРОИЗВОДИТЕЛЬ", 180),
			("privacy", "ПРИВАТНОСТЬ", 160),
			("flags", "ФЛАГИ", 220),
			("raw_hex", "RAW HEX", 260),
		))
		self.bluetooth_ad_table.bind("<<TreeviewSelect>>", self.on_bluetooth_selected)

		bandwidth_panel = ttk.Frame(monitor_tab, style="Panel.TFrame", padding=18)
		bandwidth_panel.pack(fill="x", pady=(0, 16))
		ttk.Label(bandwidth_panel, text="СКОРОСТЬ СЕТЕВОГО АДАПТЕРА", style="Section.TLabel").pack(anchor="w")
		self.bandwidth_receive = tk.StringVar(value="—")
		self.bandwidth_send = tk.StringVar(value="—")
		self.bandwidth_status = tk.StringVar(value="Сбор счётчиков Windows запускается…")
		rate_row = ttk.Frame(bandwidth_panel, style="Panel.TFrame")
		rate_row.pack(fill="x", pady=(12, 4))
		ttk.Label(rate_row, text="Приём:", style="MetricCaption.TLabel").pack(side="left")
		ttk.Label(rate_row, textvariable=self.bandwidth_receive, style="Metric.TLabel").pack(side="left", padx=(8, 28))
		ttk.Label(rate_row, text="Передача:", style="MetricCaption.TLabel").pack(side="left")
		ttk.Label(rate_row, textvariable=self.bandwidth_send, style="Metric.TLabel").pack(side="left", padx=8)
		ttk.Label(bandwidth_panel, textvariable=self.bandwidth_status, style="Muted.TLabel").pack(anchor="w")
		ttk.Label(
			bandwidth_panel,
			text="Суммарные счётчики адаптеров этого компьютера; трафик отдельных устройств и содержимое пакетов не анализируются.",
			style="Muted.TLabel",
			wraplength=760,
		).pack(anchor="w", pady=(8, 0))

		wol_panel = ttk.Frame(monitor_tab, style="Panel.TFrame", padding=18)
		wol_panel.pack(fill="x")
		ttk.Label(wol_panel, text="WAKE-ON-LAN", style="Section.TLabel").pack(anchor="w")
		wol_row = ttk.Frame(wol_panel, style="Panel.TFrame")
		wol_row.pack(fill="x", pady=(12, 4))
		ttk.Label(wol_row, text="MAC компьютера:").pack(side="left", padx=(0, 8))
		self.wol_mac_value = tk.StringVar()
		ttk.Entry(wol_row, textvariable=self.wol_mac_value, width=22).pack(side="left")
		ttk.Button(wol_row, text="Отправить magic packet", command=self.send_wol, style="Accent.TButton").pack(side="left", padx=8)
		ttk.Label(
			wol_panel,
			text="Устройство должно поддерживать WoL, иметь включённую функцию в BIOS/UEFI и быть доступно в локальном широковещательном сегменте.",
			style="Muted.TLabel",
			wraplength=760,
		).pack(anchor="w", pady=(6, 0))

		netflow_panel = ttk.Frame(monitor_tab, style="Panel.TFrame", padding=18)
		netflow_panel.pack(fill="both", expand=True, pady=(16, 0))
		ttk.Label(netflow_panel, text="NETFLOW V9 · СВОДКА ПО ПРОТОКОЛАМ", style="Section.TLabel").pack(anchor="w")
		netflow_controls = ttk.Frame(netflow_panel, style="Panel.TFrame")
		netflow_controls.pack(fill="x", pady=(10, 4))
		ttk.Label(netflow_controls, text="IP экспортера:").pack(side="left", padx=(0, 6))
		self.netflow_source_value = tk.StringVar()
		ttk.Entry(netflow_controls, textvariable=self.netflow_source_value, width=17).pack(side="left")
		ttk.Label(netflow_controls, text="UDP порт:").pack(side="left", padx=(12, 6))
		self.netflow_port_value = tk.StringVar(value="2055")
		ttk.Entry(netflow_controls, textvariable=self.netflow_port_value, width=7).pack(side="left")
		self.netflow_button = ttk.Button(netflow_controls, text="Начать приём", command=self.start_netflow, style="Accent.TButton")
		self.netflow_button.pack(side="left", padx=8)
		ttk.Button(netflow_controls, text="Экспорт сводки", command=lambda: self.export_table("netflow_v9", self.netflow_tree)).pack(side="left")
		self.netflow_status = tk.StringVar(value="Отключено · настройте ваш роутер отправлять NetFlow v9 на локальный адрес этого ПК.")
		ttk.Label(netflow_panel, textvariable=self.netflow_status, style="Muted.TLabel", wraplength=760).pack(anchor="w", pady=(0, 8))
		self.netflow_tree = self._make_tree(netflow_panel, (
			("protocol", "Протокол", 220),
			("flows", "Записей", 100),
			("bytes", "Байты", 180),
		))
		ttk.Label(
			netflow_panel,
			text="Принимаются только пакеты NetFlow v9 от указанного IP в локальной подсети. Адреса узлов и содержимое пакетов не сохраняются; NetFlow v9 не аутентифицирован, ограничьте входящий UDP порт в брандмауэре.",
			style="Muted.TLabel",
			wraplength=760,
		).pack(anchor="w", pady=(8, 0))

		downloads_actions = ttk.Frame(downloads_tab)
		downloads_actions.pack(fill="x", pady=(0, 12))
		ttk.Button(downloads_actions, text="Обновить список", command=self._refresh_downloads).pack(side="left")
		ttk.Button(downloads_actions, text="Открыть файл", command=self._open_selected_download, style="Accent.TButton").pack(side="left", padx=8)
		ttk.Button(downloads_actions, text="Показать папку", command=self._open_selected_download_folder).pack(side="left")
		ttk.Label(downloads_tab, text="Здесь отображаются файлы, сохранённые из вкладок приложения.", style="Muted.TLabel").pack(anchor="w", pady=(0, 12))
		self.downloads_tree = self._make_tree(downloads_tab, (
			("name", "Файл", 260),
			("format", "Формат", 90),
			("saved_at", "Дата сохранения", 170),
			("path", "Расположение", 480),
		))
		self.downloads_tree.bind("<Double-1>", lambda _event: self._open_selected_download())

		self.status = tk.StringVar(value="Сканирование Wi-Fi доступно; список клиентов загружается из CSV роутера.")
		status_bar = ttk.Frame(self.root, padding=(28, 8, 28, 14))
		status_bar.pack(fill="x")
		ttk.Label(status_bar, textvariable=self.status, style="Muted.TLabel").pack(anchor="w")
		self._translate_widget_tree(self.root)
		self.language_button.configure(text="EN" if self.language == "ru" else "RU")

	def _metric_card(self, parent, caption, variable):
		card = tk.Canvas(parent, height=82, bg=BG, highlightthickness=0)
		card.pack(side="left", fill="x", expand=True, padx=(0, 10))
		value_label = tk.Label(card, textvariable=variable, background=PANEL, foreground=ACCENT,
							   font=("JetBrains Mono", 20, "bold"))
		caption_label = tk.Label(card, text=caption.upper(), background=PANEL, foreground=MUTED,
								 font=("JetBrains Mono", 8, "bold"))

		def draw_card(_event=None):
			width = max(card.winfo_width(), 180)
			card.delete("all")
			card.create_polygon(CHAMFER_SIZE, 2, width - 2, 2, width - 2, 68, width - 16, 80, 2, 80, 2, 16,
								outline=BORDER, fill=PANEL, width=1)
			card.create_line(14, 3, 52, 3, fill=CYAN, width=3)
			card.create_rectangle(width - 54, 12, width - 46, 20, outline=ACCENT, fill=ACCENT)
			card.create_window(16, 18, anchor="nw", window=value_label)
			card.create_window(16, 57, anchor="nw", window=caption_label)
			card.create_text(width - 10, 72, text=MICRO_TEXT, anchor="e", fill=MUTED,
							 font=("Consolas", 6, "bold"))

		card.bind("<Configure>", draw_card)
		card.after_idle(draw_card)
		return card

	def _make_tree(self, parent, columns):
		table = ttk.Frame(parent, style="Panel.TFrame", padding=1)
		table.pack(fill="both", expand=True)
		tree = ttk.Treeview(table, columns=tuple(column[0] for column in columns), show="headings")
		scrollbar = ttk.Scrollbar(table, orient="vertical", command=tree.yview)
		horizontal_scrollbar = ttk.Scrollbar(table, orient="horizontal", command=tree.xview)
		tree.configure(yscrollcommand=scrollbar.set, xscrollcommand=horizontal_scrollbar.set)
		for key, title, width in columns:
			tree.heading(key, text=title)
			tree.column(key, width=width, minwidth=36, stretch=False, anchor="w")
		tree.tag_configure("odd", background="#171A27")
		tree.tag_configure("even", background=PANEL)
		tree.tag_configure("empty", foreground=MUTED)
		tree.grid(row=0, column=0, sticky="nsew")
		scrollbar.grid(row=0, column=1, sticky="ns")
		horizontal_scrollbar.grid(row=1, column=0, sticky="ew")
		table.rowconfigure(0, weight=1)
		table.rowconfigure(1, weight=0)
		table.columnconfigure(0, weight=1)
		tree.bind(
			"<Configure>",
			lambda event, target=tree, specs=columns: self._resize_tree_columns(target, specs, event.width),
			add="+",
		)
		tree.bind("<Motion>", self._schedule_tree_tooltip, add="+")
		tree.bind("<Leave>", self._hide_tree_tooltip, add="+")
		return tree

	def _resize_tree_columns(self, tree, columns, available_width):
		base_widths = [column[2] for column in columns]
		total_width = sum(base_widths)
		available_width = max(1, available_width - 2)
		if available_width >= total_width:
			widths = list(base_widths)
			widths[-1] += available_width - total_width
		else:
			scale = available_width / total_width
			widths = [max(36, int(width * scale)) for width in base_widths]
			excess = sum(widths) - available_width
			for index in sorted(range(len(widths)), key=lambda item: widths[item], reverse=True):
				reduction = min(widths[index] - 36, excess)
				widths[index] -= reduction
				excess -= reduction
				if excess <= 0:
					break
		for (key, _title, _width), width in zip(columns, widths):
			tree.column(key, width=width)

	def _schedule_tree_tooltip(self, event):
		tree = event.widget
		region = tree.identify_region(event.x, event.y)
		column = tree.identify_column(event.x)
		if region not in ("cell", "heading") or not column or column == "#0":
			self._hide_tree_tooltip()
			return
		column_index = int(column[1:]) - 1
		columns = tree["columns"]
		if column_index < 0 or column_index >= len(columns):
			self._hide_tree_tooltip()
			return
		row = tree.identify_row(event.y) if region == "cell" else ""
		value = tree.set(row, columns[column_index]) if row else tree.heading(columns[column_index], "text")
		if not value:
			self._hide_tree_tooltip()
			return
		target = (tree, row, column, region)
		if target == self._tree_tooltip_target:
			return
		self._hide_tree_tooltip()
		self._tree_tooltip_target = target
		self._tree_tooltip_job = self.root.after(
			500,
			lambda: self._show_tree_tooltip(value, event.x_root, event.y_root),
		)

	def _show_tree_tooltip(self, value, x, y):
		self._tree_tooltip_job = None
		window = tk.Toplevel(self.root)
		window.wm_overrideredirect(True)
		window.configure(bg=BORDER)
		wraplength = max(240, min(700, self.root.winfo_width() - 48))
		tk.Label(
			window,
			text=self._tr(value),
			background=PANEL_ALT,
			foreground=FG,
			font=("Consolas", 9),
			justify="left",
			wraplength=wraplength,
			padx=10,
			pady=8,
		).pack(padx=1, pady=1)
		window.wm_geometry(f"+{x + 14}+{y + 18}")
		self._tree_tooltip_window = window

	def _hide_tree_tooltip(self, _event=None):
		if self._tree_tooltip_job is not None:
			self.root.after_cancel(self._tree_tooltip_job)
			self._tree_tooltip_job = None
		if self._tree_tooltip_window is not None:
			self._tree_tooltip_window.destroy()
			self._tree_tooltip_window = None
		self._tree_tooltip_target = None

	def _load_download_history(self):
		self.download_history = []
		try:
			with open(self.download_history_path, "r", encoding="utf-8") as history_file:
				history = json.load(history_file)
			if not isinstance(history, list):
				raise ValueError("Файл истории загрузок имеет неверный формат.")
			self.download_history = [
				entry for entry in history
				if isinstance(entry, dict)
				and all(isinstance(entry.get(key), str) for key in ("path", "name", "format", "saved_at"))
			]
		except FileNotFoundError:
			pass
		except (OSError, json.JSONDecodeError, ValueError) as error:
			self._show_message("error", "Не удалось загрузить список файлов", str(error))
		self._refresh_downloads()

	def _save_download_history(self):
		os.makedirs(self.config_dir, exist_ok=True)
		with open(self.download_history_path, "w", encoding="utf-8") as history_file:
			json.dump(self.download_history, history_file, ensure_ascii=False, indent=2)

	def _record_download(self, path):
		absolute_path = os.path.abspath(path)
		entry = {
			"path": absolute_path,
			"name": os.path.basename(absolute_path),
			"format": os.path.splitext(absolute_path)[1].lstrip(".").upper(),
			"saved_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
		}
		normalized_path = os.path.normcase(absolute_path)
		self.download_history = [
			item for item in self.download_history
			if os.path.normcase(item["path"]) != normalized_path
		]
		self.download_history.insert(0, entry)
		self._save_download_history()
		self._refresh_downloads()

	def _refresh_downloads(self):
		if not hasattr(self, "downloads_tree"):
			return
		rows = [
			(entry["name"], entry["format"], entry["saved_at"], entry["path"])
			for entry in getattr(self, "download_history", [])
		]
		self._fill_tree(self.downloads_tree, rows, "Сохранённых файлов пока нет")

	def _selected_download(self):
		if not hasattr(self, "downloads_tree"):
			return None
		selection = self.downloads_tree.selection()
		if not selection:
			self._show_message("info", "Файл не выбран", "Выберите файл в списке.")
			return None
		values = self.downloads_tree.item(selection[0], "values")
		if len(values) < 4:
			return None
		return values[3]

	def _open_selected_download(self):
		path = self._selected_download()
		if not path:
			return
		try:
			os.startfile(path)
		except OSError as error:
			self._show_message("error", "Не удалось открыть файл", str(error))

	def _open_selected_download_folder(self):
		path = self._selected_download()
		if not path:
			return
		try:
			os.startfile(os.path.dirname(path))
		except OSError as error:
			self._show_message("error", "Не удалось открыть папку", str(error))

	def export_table(self, name, tree):
		columns = tree["columns"]
		headers = [tree.heading(column, "text") for column in columns]
		rows = [
			tree.item(item, "values")
			for item in tree.get_children()
			if "empty" not in tree.item(item, "tags")
		]
		if not rows:
			self._show_message("info", "Нет данных", "Сначала получите или загрузите вывод во вкладке.")
			return

		default_name = f"{name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
		downloads_dir = os.path.join(self.config_dir, "Downloads")
		try:
			os.makedirs(downloads_dir, exist_ok=True)
		except OSError as error:
			self._show_message("error", "Ошибка экспорта", str(error))
			return
		path = self._file_dialog(filedialog.asksaveasfilename,
			parent=self.root,
			title="Сохранить вывод",
			initialdir=downloads_dir,
			initialfile=default_name,
			defaultextension=".csv",
			filetypes=(("CSV", "*.csv"), ("Текстовый файл", "*.txt"), ("XML", "*.xml"), ("HTML", "*.html")),
			confirmoverwrite=True,
		)
		if not path:
			return
		extension = os.path.splitext(path)[1].lower()
		if extension not in (".csv", ".txt", ".xml", ".html"):
			path += ".csv"
			extension = ".csv"
		try:
			if extension == ".csv":
				with open(path, "w", encoding="utf-8-sig", newline="") as output_file:
					writer = csv.writer(output_file)
					writer.writerow(headers)
					writer.writerows(rows)
			elif extension == ".txt":
				with open(path, "w", encoding="utf-8") as output_file:
					output_file.write(f"{name} — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
					for row in rows:
						output_file.write(" | ".join(
							f"{header}: {value}" for header, value in zip(headers, row)
						) + "\n")
			else:
				write_structured_report(path, name, {"headers": headers, "rows": rows})
			self._record_download(path)
			self.status.set(f"Вывод сохранён: {path}")
		except (OSError, csv.Error) as error:
			self._show_message("error", "Ошибка экспорта", str(error))

	def _draw_header(self, _event=None):
		canvas = self.header_canvas
		canvas.delete("all")
		width = max(canvas.winfo_width(), 1)
		canvas.create_rectangle(0, 12, 6, 104, fill=ACCENT, outline="")
		canvas.create_line(18, 116, width - 18, 116, fill=CYAN, width=1)
		canvas.create_line(width - 120, 116, width - 18, 116, fill=ACCENT, width=3)
		canvas.create_text(24, 31, text="WI-FI // LOCAL MAP", anchor="w", fill=ACCENT, font=("Consolas", 22, "bold"))
		canvas.create_text(25, 62, text=self._tr("ЛОКАЛЬНАЯ СЕТЬ  /  ОБЗОР ЭФИРА И КЛИЕНТОВ"), anchor="w", fill=CYAN, font=("Consolas", 9, "bold"))
		canvas.create_text(25, 91, text=self._tr("HUD.SYS ГОТОВ  ·  WINDOWS NETWORK INTERFACE"), anchor="w", fill=MUTED, font=("Consolas", 8))
		self._draw_rain()

	def _draw_rain(self):
		canvas = self.header_canvas
		width = max(canvas.winfo_width(), 1)
		for column, x in enumerate(range(max(360, width - 320), width - 6, 25)):
			lead = (self.rain_offset * 5 + column * 19) % 88
			for trail in range(4):
				y = 12 + (lead - trail * 17) % 88
				glyph = "1" if (column + trail + self.rain_offset) % 2 else "0"
				color = ACCENT if trail == 0 else CYAN if trail < 3 else "#17323F"
				canvas.create_text(x, y, text=glyph, fill=color, font=("Consolas", 9), tags=("rain",))

	def _animate_header(self):
		self.rain_offset += 1
		self.header_canvas.delete("rain")
		self._draw_rain()
		self.rain_job = self.root.after(800, self._animate_header)

	def _schedule_bandwidth_poll(self):
		self.bandwidth_poll_job = None
		if self.bandwidth_poll_running:
			return
		self.bandwidth_poll_running = True
		threading.Thread(target=self._bandwidth_poll_worker, daemon=True).start()
		self.bandwidth_poll_job = self.root.after(100, self._check_bandwidth_poll)

	def _bandwidth_poll_worker(self):
		try:
			counters = read_network_counters()
			error = ""
		except (OSError, subprocess.SubprocessError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exception:
			counters = {}
			error = str(exception)
		sampled_at = perf_counter()
		self.bandwidth_poll_result.put((counters, sampled_at, error))

	def _check_bandwidth_poll(self):
		try:
			result = self.bandwidth_poll_result.get_nowait()
		except queue.Empty:
			self.bandwidth_poll_job = self.root.after(100, self._check_bandwidth_poll)
			return
		self._finish_bandwidth_poll(*result)

	def _finish_bandwidth_poll(self, counters, sampled_at, error):
		self.bandwidth_poll_running = False
		if error:
			self.bandwidth_status.set(f"Счётчики недоступны: {error}")
		elif not counters:
			self.bandwidth_status.set("Windows не вернула счётчики сетевых адаптеров.")
		else:
			received_rate, sent_rate = calculate_bandwidth_rates(
				self.bandwidth_snapshot or {},
				counters,
				sampled_at - self.bandwidth_sampled_at if self.bandwidth_sampled_at is not None else 0,
			)
			self.bandwidth_receive.set(format_bandwidth(received_rate))
			self.bandwidth_send.set(format_bandwidth(sent_rate))
			self.bandwidth_snapshot = counters
			self.bandwidth_sampled_at = sampled_at
			self.bandwidth_status.set(f"Обновлено: {datetime.now().strftime('%H:%M:%S')} · все адаптеры этого компьютера")
			self.bandwidth_samples.append({
				"timestamp": datetime.now().isoformat(timespec="seconds"),
				"receive_bytes_per_second": round(received_rate),
				"transmit_bytes_per_second": round(sent_rate),
			})
			del self.bandwidth_samples[:-600]
		self.bandwidth_poll_job = self.root.after(2000, self._schedule_bandwidth_poll)

	def send_wol(self):
		try:
			packet = create_wol_packet(self.wol_mac_value.get())
			with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
				sender.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
				sender.sendto(packet, ("255.255.255.255", 9))
			self.status.set("Wake-on-LAN пакет отправлен на широковещательный адрес локальной сети.")
		except (OSError, ValueError) as error:
			self._show_message("error", "Не удалось отправить WoL", str(error))

	def start_netflow(self):
		if self.netflow_running:
			return
		try:
			self.scan_router()
			network = self.get_subnet()
			if network is None or not any(network.subnet_of(item) for item in PRIVATE_NETWORKS):
				raise ValueError("Для NetFlow нужен активный адаптер в частной сети RFC 1918.")
			local_ip = ipaddress.IPv4Address(self.router_info.get("ipv4", ""))
			source = ipaddress.IPv4Address(
				self.netflow_source_value.get().strip() or self.router_info.get("gateway", "")
			)
			if source not in network:
				raise ValueError("IP экспортера должен находиться в локальной подсети этого адаптера.")
			port = int(self.netflow_port_value.get())
			if not 1024 <= port <= 65535:
				raise ValueError("Укажите UDP-порт от 1024 до 65535.")
			listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
			try:
				listener.bind((str(local_ip), port))
				listener.settimeout(0.5)
			except OSError:
				listener.close()
				raise
		except (OSError, ValueError, subprocess.SubprocessError) as error:
			self._show_message("error", "Не удалось запустить NetFlow", str(error))
			return

		self.netflow_session += 1
		session = self.netflow_session
		stop_event = threading.Event()
		self.netflow_socket = listener
		self.netflow_stop_event = stop_event
		self.netflow_running = True
		self.netflow_totals = {}
		self.netflow_source_value.set(str(source))
		self._fill_tree(self.netflow_tree, (), "Ожидание NetFlow v9")
		self.netflow_status.set(f"Слушаю {local_ip}:{port}; принимаю только от {source}.")
		self._set_widget_text(self.netflow_button, "Остановить приём")
		threading.Thread(
			target=self._netflow_worker,
			args=(session, listener, stop_event, str(source)),
			daemon=True,
		).start()

	def stop_netflow(self):
		if self.netflow_stop_event is not None:
			self.netflow_stop_event.set()
		if self.netflow_socket is not None:
			self.netflow_socket.close()
			self.netflow_socket = None
		if self.netflow_running:
			self.netflow_session += 1
			self.netflow_running = False
			self._set_widget_text(self.netflow_button, "Начать приём")
			self.netflow_status.set("Приём NetFlow v9 остановлен.")

	def _netflow_worker(self, session, listener, stop_event, expected_source):
		collector = NetFlowV9Collector()
		totals = {}
		last_publish = perf_counter()
		last_error = ""
		try:
			while not stop_event.is_set():
				try:
					packet, address = listener.recvfrom(65535)
				except socket.timeout:
					packet = None
				except OSError as error:
					if not stop_event.is_set():
						last_error = str(error)
					break
				if packet is not None and address[0] == expected_source:
					try:
						records = collector.ingest(packet, expected_source)
					except ValueError as error:
						last_error = str(error)
					else:
						for record in records:
							summary = totals.setdefault(record["protocol"], {"flows": 0, "bytes": 0})
							summary["flows"] += 1
							summary["bytes"] += record["bytes"]
				if perf_counter() - last_publish >= 1:
					snapshot = {key: value.copy() for key, value in totals.items()}
					self._post_to_ui(
						lambda values=snapshot, error=last_error: self._update_netflow(session, values, error)
					)
					last_error = ""
					last_publish = perf_counter()
		finally:
			self._post_to_ui(lambda: self._finish_netflow(session, listener))

	def _update_netflow(self, session, totals, error):
		if session != self.netflow_session or not self.netflow_running:
			return
		self.netflow_totals = totals
		rows = [
			(protocol, values["flows"], values["bytes"])
			for protocol, values in sorted(totals.items(), key=lambda item: item[1]["bytes"], reverse=True)
		]
		self._fill_tree(self.netflow_tree, rows, "Ожидание данных NetFlow v9")
		if error:
			self.netflow_status.set(f"Ошибка пакета экспортера: {error}")
		else:
			self.netflow_status.set(f"Приём активен · агрегировано протоколов: {len(totals)}")

	def _finish_netflow(self, session, listener):
		if session != self.netflow_session:
			return
		self.netflow_running = False
		if self.netflow_socket is listener:
			self.netflow_socket.close()
			self.netflow_socket = None
		self._set_widget_text(self.netflow_button, "Начать приём")
		self.netflow_status.set("Приём NetFlow v9 завершён.")

	def _schedule_wifi_refresh(self):
		self.wifi_refresh_job = None
		if not self.wifi_auto_refresh_var.get():
			return
		if not self.wifi_scan_running:
			self.scan_wifi(automatic=True)
		interval_seconds = int(self.wifi_refresh_interval_var.get().split()[0])
		self.wifi_refresh_job = self.root.after(interval_seconds * 1000, self._schedule_wifi_refresh)

	def _reset_wifi_refresh_schedule(self):
		if self.wifi_refresh_job is not None:
			self.root.after_cancel(self.wifi_refresh_job)
			self.wifi_refresh_job = None
		if self.wifi_auto_refresh_var.get():
			self.wifi_refresh_job = self.root.after(0, self._schedule_wifi_refresh)

	def scan_wifi(self, automatic=False):
		if self.wifi_scan_running:
			return
		self.wifi_scan_running = True
		self._set_widget_text(self.scan_wifi_button, "Сканирование…", state="disabled")
		self.status.set("Обновление списка Wi-Fi-сетей…")
		thread = threading.Thread(target=self._wifi_scan_worker, args=(automatic,), daemon=True)
		thread.start()

	def _wifi_scan_worker(self, automatic):
		try:
			if platform.system() != "Windows":
				payload = read_unix_wifi_state()
				self._post_to_ui(lambda result=payload: self._wifi_scan_finished(result))
				return
			network_result = subprocess.run(
				["netsh", "wlan", "show", "networks", "mode=bssid"],
				capture_output=True,
				text=True,
				encoding="mbcs",
				errors="replace",
				timeout=12,
				check=True,
			)
			interface_result = subprocess.run(
				["netsh", "wlan", "show", "interfaces"],
				capture_output=True,
				text=True,
				encoding="mbcs",
				errors="replace",
				timeout=12,
				check=True,
			)
			router_result = subprocess.run(
				["ipconfig", "/all"],
				capture_output=True,
				text=True,
				encoding="oem",
				errors="replace",
				timeout=12,
				check=True,
			)
			try:
				frequency_by_bssid, frequency_error = read_wifi_frequencies()
			except OSError as error:
				frequency_by_bssid = {}
				frequency_error = str(error)
			payload = {
				"networks": parse_wifi_networks(network_result.stdout),
				"interfaces": parse_wifi_interfaces(interface_result.stdout),
				"router_adapters": parse_router_info(router_result.stdout),
				"frequency_by_bssid": frequency_by_bssid,
				"frequency_error": frequency_error,
			}
			self._post_to_ui(lambda result=payload: self._wifi_scan_finished(result))
		except (OSError, subprocess.SubprocessError, json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
			self._post_to_ui(lambda failure=error: self._wifi_scan_failed(failure, automatic))

	def _wifi_scan_failed(self, error, automatic):
		self.wifi_scan_running = False
		self._set_widget_text(self.scan_wifi_button, "Обновить список сетей", state="normal")
		self.health_label.set("Ошибка сканирования")
		self.status.set(f"Не удалось обновить Wi-Fi-сети: {error}")
		if not automatic:
			self._show_message("error", "Не удалось просканировать Wi-Fi", str(error))

	def _wifi_scan_finished(self, payload):
		self.wifi_scan_running = False
		self._set_widget_text(self.scan_wifi_button, "Обновить список сетей", state="normal")
		self.networks = payload["networks"]
		self.interfaces = payload["interfaces"]
		self._fill_tree(self.interface_tree, self.interfaces, "Беспроводные интерфейсы не найдены")
		frequency_by_bssid = payload["frequency_by_bssid"]
		frequency_error = payload["frequency_error"]
		matched_frequencies = 0
		for network in self.networks:
			frequency = frequency_by_bssid.get(normalize_bssid(network.get("bssid", "")))
			if frequency:
				network["frequency"] = frequency
				network["band"] = wifi_band({"frequency": frequency})
				matched_frequencies += 1
			network["security_assessment"] = classify_wifi_security(network)[0]
		summary = summarize_wifi_channels(self.networks)
		if matched_frequencies:
			summary += f" · Точная частота получена для {matched_frequencies}/{len(self.networks)} BSSID через Windows WLAN API."
		else:
			summary += " · Точная частота не получена; диапазон может быть оценён по номеру канала."
		if frequency_error:
			summary += f" Предупреждение WLAN API: {frequency_error}"
		summary += " · WPS помечается только при наличии явных данных."
		self.channel_summary.set(summary)
		self._fill_wifi_tree()
		self._apply_router_adapters(payload["router_adapters"])
		self.wifi_details = {
			"scanned_at": datetime.now().isoformat(timespec="seconds"),
			"networks": self.networks,
			"interfaces": self.interfaces,
			"router_clients": self.devices,
		}
		self.network_metric.set(str(len(self.networks)))
		self.interface_metric.set(str(len(self.interfaces)))
		self.device_metric.set(str(len(self.devices)))
		self.health_label.set("Сканирование завершено")
		self.status.set(
			f"Обновлено: {datetime.now().strftime('%H:%M:%S')} · точек доступа: {len(self.networks)}, "
			f"беспроводных интерфейсов: {len(self.interfaces)}. Список клиентов роутера доступен только через CSV."
		)

	def _fill_wifi_tree(self):
		def row_tags(network):
			quality = wifi_signal_quality(network.get("signal", ""))
			security_tier = classify_wifi_security(network)[1]
			tags = []
			if quality != "unknown":
				tags.append(f"signal_{quality}")
			if security_tier in ("weak", "secure"):
				tags.append(f"security_{security_tier}")
			return tags

		self._fill_tree(self.wifi_tree, self.networks, "Нет сетей в зоне действия", row_tags)

	def scan_interfaces(self):
		if platform.system() != "Windows":
			try:
				interfaces, _router_adapters = read_unix_network_state()
			except (OSError, ValueError, subprocess.SubprocessError) as error:
				self._show_message("error", "Не удалось обновить интерфейсы", str(error))
				return
			self.interfaces = interfaces
			self._fill_tree(self.interface_tree, interfaces, "Сетевые интерфейсы не найдены")
			return
		try:
			result = subprocess.run(
				["netsh", "wlan", "show", "interfaces"],
				capture_output=True,
				text=True,
				encoding="mbcs",
				errors="replace",
				timeout=12,
				check=True,
			)
			self.interfaces = parse_wifi_interfaces(result.stdout)
			self._fill_tree(self.interface_tree, self.interfaces, "Беспроводные интерфейсы не найдены")
		except (OSError, subprocess.SubprocessError) as error:
			raise

	def scan_router(self):
		if platform.system() != "Windows":
			_interfaces, adapters = read_unix_network_state()
			active = self._apply_router_adapters(adapters)
			self.status.set("Данные роутера обновлены" if active else "Активный шлюз роутера не найден")
			return active
		try:
			result = subprocess.run(
				["ipconfig", "/all"],
				capture_output=True,
				text=True,
				encoding="oem",
				errors="replace",
				timeout=12,
				check=True,
			)
			adapters = parse_router_info(result.stdout)
			active = self._apply_router_adapters(adapters)
			self.status.set("Данные роутера обновлены" if active else "Активный шлюз роутера не найден")
			return active
		except (OSError, subprocess.SubprocessError) as error:
			raise

	def _scan_router_from_ui(self):
		try:
			self.scan_router()
		except (OSError, ValueError, subprocess.SubprocessError) as error:
			self._show_message("error", "Не удалось обновить данные роутера", str(error))

	def _apply_router_adapters(self, adapters):
		active = next((adapter for adapter in adapters if adapter.get("gateway") and adapter.get("ipv4")), None)
		if active:
			self.router_info = active
			values = (
				("Сеть", next((interface.get("ssid", "") for interface in self.interfaces if interface.get("state", "") and interface.get("ssid")), "")),
				("Имя адаптера", active.get("adapter", "")),
				("Описание адаптера", active.get("description", "")),
				("IP-адрес компьютера", active.get("ipv4", "")),
				("Маска подсети", active.get("subnet", "")),
				("Шлюз роутера", active.get("gateway", "")),
				("DHCP-сервер", active.get("dhcp_server", "")),
				("DHCP", active.get("dhcp_enabled", "")),
				("DNS-серверы", ", ".join(active.get("dns", []))),
				("MAC-адрес адаптера", active.get("mac", "")),
				("Аренда получена", active.get("lease_obtained", "")),
				("Аренда истекает", active.get("lease_expires", "")),
			)
		else:
			self.router_info = {}
			values = (("Состояние", "Активный беспроводной шлюз не найден"),)
		self._fill_tree(self.router_tree, values, "Данные роутера недоступны")
		network = self.get_subnet()
		if network and not self.scan_range_value.get().strip():
			self.scan_range_value.set(str(network))
		return active

	def get_subnet(self):
		if not self.router_info:
			return None
		try:
			ipv4 = self.router_info.get("ipv4", "")
			if not ipv4:
				return None
			subnet = self.router_info.get("subnet") or "24"
			return ipaddress.IPv4Network(f"{ipv4}/{subnet}", strict=False)
		except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
			return None

	def parse_arp(self):
		now = perf_counter()
		if self._arp_cache and now - self._arp_cache_time < 2:
			return dict(self._arp_cache)
		mapping = {}
		try:
			result = subprocess.run(["arp", "-a"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8)
			for line in result.stdout.splitlines():
				match = re.search(r"([0-9]+(?:\.[0-9]+){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", line)
				if not match:
					ip_match = re.search(r"\((\d+(?:\.\d+){3})\)", line)
					mac_match = re.search(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b", line)
					if ip_match and mac_match:
						mapping[ip_match.group(1)] = mac_match.group(1).upper()
					continue
				if match:
					mapping[match.group(1)] = re.sub(r"[-:]", ":", match.group(2)).upper()
		except (OSError, subprocess.SubprocessError):
			pass
		self._arp_cache = mapping
		self._arp_cache_time = now
		return mapping

	@staticmethod
	def ping_host(ip):
		started = perf_counter()
		system = platform.system()
		command = (
			["ping", "-n", "1", "-w", "220", ip]
			if system == "Windows"
			else ["ping", "-c", "1", "-W", "1", ip]
			if system == "Linux"
			else ["ping", "-c", "1", "-W", "1000", ip]
		)
		try:
			result = subprocess.run(
				command,
				capture_output=True,
				text=True,
				encoding="utf-8",
				errors="replace",
				timeout=2,
			)
			if result.returncode == 0:
				return round((perf_counter() - started) * 1000)
		except (OSError, subprocess.SubprocessError):
			pass
		return None

	@staticmethod
	def get_vendor(mac):
		if not mac:
			return "Неизвестно"
		normalized = mac.upper().replace("-", ":")
		if not re.fullmatch(r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}", normalized):
			return "Некорректный MAC"
		if int(normalized[:2], 16) & 0x02:
			return "Локальный/случайный MAC"
		prefix = normalized[:8]
		return OUI_VENDOR.get(prefix, "Неизвестный производитель")

	@staticmethod
	def classify_device(ip, mac, hostname, open_ports, gateway, vendor, netbios_name=""):
		ports = set(int(item.split("/", 1)[0]) for item in open_ports if item.split("/", 1)[0].isdigit())
		name = f"{hostname} {netbios_name}".lower()

		if ip == gateway:
			return "Роутер / шлюз", "высокая"
		if any(marker in name for marker in ("access-point", "accesspoint", "router-", "роутер", "точка-доступа", "wifi-ap")):
			return "Точка доступа / маршрутизатор", "средняя"
		if any(marker in name for marker in ("printer", "print-", "принтер", "laserjet", "deskjet", "pixma")):
			return "Принтер / MFP", "высокая"
		if any(marker in name for marker in ("camera", "cam-", "ipcam", "камера", "webcam")):
			return "IP-камера / видеосистема", "средняя"
		if any(marker in name for marker in ("alarm", "motion", "door-sensor", "door sensor", "smoke", "датчик сигнализации", "датчик движения", "датчик открытия", "охранн", "сигнализац")):
			return "Датчик сигнализации", "средняя"
		if any(marker in name for marker in ("speaker", "soundbar", "sonos", "bose", "jbl", "alexa", "echo", "google-home", "homepod", "колонка", "динамик")):
			return "Умная колонка / аудиосистема", "средняя"
		if any(marker in name for marker in ("iphone", "ipad", "android", "phone", "pixel", "galaxy", "xiaomi", "huawei", "телефон")):
			return "Мобильное устройство", "средняя"
		if any(marker in name for marker in ("smart-tv", "smarttv", "android-tv", "телевизор", "chromecast", "firetv")):
			return "Smart TV / медиаприставка", "средняя"
		if any(marker in name for marker in ("sensor", "thermostat", "bulb", "plug", "iot", "esp-", "датчик", "умный")):
			return "IoT / умное устройство", "низкая"
		if any(marker in name for marker in ("desktop-", "laptop-", "workstation", "notebook", "computer", "surface", "компьютер")):
			return "Компьютер", "средняя"
		if 9100 in ports or 515 in ports or 631 in ports:
			return "Принтер / MFP", "высокая"
		if 554 in ports or 8000 in ports:
			return "IP-камера / видеосистема", "высокая"
		if 3389 in ports or 445 in ports or 135 in ports or 139 in ports:
			return "Компьютер с Windows", "высокая"
		if 22 in ports:
			if vendor in ("Raspberry Pi",):
				return "Raspberry Pi / одноплатный ПК", "высокая"
			if any(word in name for word in ("nas", "synology", "qnap", "freenas", "truenas")):
				return "NAS / сетевое хранилище", "высокая"
			return "Linux / сервер", "средняя"
		if 80 in ports or 8080 in ports or 8443 in ports:
			if vendor in ("Samsung", "LG Electronics", "Sony"):
				return f"Устройство {vendor} (тип не определён)", "низкая"
			if vendor == "Nest Labs":
				return "Умный дом / датчик", "средняя"
			if vendor == "Espressif":
				return "IoT / умное устройство", "средняя"
		if any(word in name for word in ("iphone", "ipad", "android", "phone", "samsung", "galaxy", "xiaomi", "huawei")):
			return "Мобильное устройство", "средняя"
		if vendor in ("Samsung", "LG Electronics", "Sony"):
			return "Smart TV / медиаприставка", "средняя"
		if vendor in ("Raspberry Pi",):
			return "Одноплатный компьютер", "средняя"
		if vendor in ("Apple",):
			return "Apple-устройство", "низкая"
		if vendor == "Espressif":
			return "IoT / умное устройство", "средняя"
		if vendor in ("Xiaomi", "Philips", "Google", "Nest Labs"):
			return "Умное устройство / IoT", "средняя"
		if vendor in ("HP", "Canon", "Epson", "Brother"):
			return "Сетевой принтер / устройство", "средняя"
		return "Неизвестное сетевое устройство", "низкая"

	@staticmethod
	def resolve_netbios_name(ip):
		if platform.system() != "Windows":
			return ""
		try:
			result = subprocess.run(
				["nbtstat", "-A", ip],
				capture_output=True,
				text=True,
				encoding="utf-8",
				errors="replace",
				timeout=1,
			)
			return parse_netbios_name(result.stdout)
		except (OSError, subprocess.SubprocessError):
			return ""

	def identify_local_host(self, ip, latency, mac_mapping, gateway):
		mac = mac_mapping.get(ip, "")
		if latency is None and not mac:
			return None
		hostname = ""
		if ip in self._hostname_cache:
			hostname = self._hostname_cache[ip]
		else:
			try:
				hostname = socket.gethostbyaddr(ip)[0]
			except (socket.herror, socket.gaierror, OSError):
				pass
			self._hostname_cache[ip] = hostname
		netbios_name = ""
		if not hostname:
			if ip in self._netbios_cache:
				netbios_name = self._netbios_cache[ip]
			else:
				netbios_name = WifiViewer.resolve_netbios_name(ip)
				self._netbios_cache[ip] = netbios_name
		vendor = WifiViewer.get_vendor(mac)
		role, confidence = WifiViewer.classify_device(
			ip, mac, hostname, (), gateway, vendor, netbios_name
		)
		sources = []
		if latency is not None:
			sources.append("ICMP")
		if mac:
			sources.append("ARP")
		return {
			"ip": ip,
			"mac": mac,
			"hostname": hostname,
			"netbios_name": netbios_name,
			"status": "Активно",
			"latency": f"{latency} мс" if latency is not None else "—",
			"ports": "—",
			"vendor": vendor,
			"role": role,
			"confidence": confidence,
			"risk": "не проверялся",
			"source": " + ".join(sources),
			"findings": "Узел обнаружен по ICMP/ARP; сетевые службы не проверялись",
		}

	@staticmethod
	def probe_http(ip, port):
		try:
			with socket.create_connection((ip, port), timeout=0.7) as connection:
				connection.sendall(f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\nUser-Agent: WiFiLocalMap/1.0\r\n\r\n".encode("ascii"))
			response = connection.recv(4096).decode("latin-1", errors="replace")
			return response
		except (OSError, socket.timeout):
			return ""

	@staticmethod
	def probe_ssh(ip, port=22):
		try:
			with socket.create_connection((ip, port), timeout=0.7) as connection:
				banner = connection.recv(256).decode("ascii", errors="replace").strip()
				return banner
		except (OSError, socket.timeout):
			return ""

	@staticmethod
	def probe_https(ip, port):
		try:
			context = ssl.create_default_context()
			context.check_hostname = False
			context.verify_mode = ssl.CERT_OPTIONAL
			with socket.create_connection((ip, port), timeout=0.8) as raw:
				with context.wrap_socket(raw, server_hostname=ip) as secure:
					cert = secure.getpeercert(binary_form=False)
					return bool(cert)
		except (ssl.SSLError, OSError, socket.timeout):
			return False

	@staticmethod
	def assess_vulnerabilities(ip, open_ports, role):
		ports = set(int(item.split("/", 1)[0]) for item in open_ports if item.split("/", 1)[0].isdigit())
		findings = []
		risk = "низкий"

		for port in (23,):
			if port in ports:
				findings.append("Telnet открыт: передача данных без шифрования")
				risk = "критический"
		for port in (21,):
			if port in ports:
				findings.append("FTP открыт: проверьте шифрование и анонимный вход")
				if risk != "критический":
					risk = "высокий"
		for port in (445, 139):
			if port in ports:
				findings.append(f"SMB/NetBIOS открыт на порту {port}: нужен контроль прав и шифрования")
				if risk not in ("критический",):
					risk = "высокий"
		for port in (3389,):
			if port in ports:
				findings.append("RDP открыт: необходим MFA/блокировка брутфорса")
				if risk not in ("критический",):
					risk = "высокий"
		if 22 in ports:
			banner = WifiViewer.probe_ssh(ip)
			if banner:
				if re.search(r"SSH-[01]", banner, re.IGNORECASE):
					findings.append("Обнаружен устаревший вариант протокола SSH")
					if risk == "низкий":
						risk = "средний"
			else:
				findings.append("SSH доступен: проверьте ключи и отключите парольный вход")
				if risk == "низкий":
					risk = "средний"

		for port in (80, 8000, 8080, 8888):
			if port in ports:
				response = WifiViewer.probe_http(ip, port)
				if response:
					server = re.search(r"(?im)^Server:\s*([^\r\n]+)", response)
					powered = re.search(r"(?im)^X-Powered-By:\s*([^\r\n]+)", response)
					banner_text = server.group(1).strip() if server else "HTTP-интерфейс"
					if powered:
						banner_text += f"; {powered.group(1).strip()}"
					findings.append(f"Порт {port}: незашифрованный HTTP ({banner_text})")
				if risk == "низкий":
					risk = "средний"

		for port in (443, 8443):
			if port in ports and not WifiViewer.probe_https(ip, port):
				findings.append(f"Порт {port}: HTTPS-сессия не прошла проверку сертификата")
				if risk == "низкий":
					risk = "средний"

		if role in ("Принтер / MFP", "Сетевой принтер / устройство"):
			if 631 in ports or 9100 in ports:
				findings.append("Административный принтер-интерфейс или порт печати доступен в сети")
				if risk == "низкий":
					risk = "средний"

		if role in ("Роутер / шлюз", "Маршрутизатор"):
			if 80 in ports or 8080 in ports:
				findings.append("Панель роутера доступна по HTTP или alternate HTTP")
				if risk == "низкий":
					risk = "средний"

		if not findings:
			findings.append("Наблюдаемых признаков уязвимости в проверенном наборе порты нет")
		return risk, " | ".join(findings)

	@staticmethod
	def inspect_host(ip, mac_mapping):
		latency = WifiViewer.ping_host(ip)
		open_ports = []
		common_ports = (21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 515, 631, 554, 3306, 3389, 5432, 5000, 5900, 6379, 8000, 8080, 8443, 8888, 9100)
		port_names = {
			21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 135: "RPC",
			139: "NetBIOS", 443: "HTTPS", 445: "SMB", 515: "LPD", 631: "IPP",
			554: "RTSP", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5000: "UPnP",
			5900: "VNC", 6379: "Redis", 8000: "HTTP-ALT", 8080: "HTTP-ALT",
			8443: "HTTPS-ALT", 8888: "HTTP-ALT", 9100: "PCL/RAW",
		}
		if latency is not None or ip in mac_mapping:
			for port in common_ports:
				try:
					with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
						connection.settimeout(0.08)
						if connection.connect_ex((ip, port)) == 0:
							open_ports.append(f"{port}/{port_names.get(port, 'TCP')}")
				except OSError:
					pass

		hostname = ""
		if latency is not None or open_ports:
			try:
				hostname = socket.gethostbyaddr(ip)[0]
			except (socket.herror, socket.gaierror, OSError):
				pass

		mac = mac_mapping.get(ip, "")
		vendor = WifiViewer.get_vendor(mac)
		gateway = mac_mapping.get("gateway", "")
		role, confidence = WifiViewer.classify_device(ip, mac, hostname, open_ports, gateway, vendor)
		risk, findings = WifiViewer.assess_vulnerabilities(ip, open_ports, role)
		return {
			"ip": ip,
			"mac": mac,
			"hostname": hostname,
			"status": "Активно" if latency is not None or open_ports else "Не отвечает",
			"latency": f"{latency} мс" if latency is not None else "—",
			"ports": ", ".join(open_ports) if open_ports else "—",
			"vendor": vendor,
			"role": role,
			"confidence": confidence,
			"risk": risk,
			"findings": findings,
		}

	def scan_network(self):
		if self.network_scan_running:
			return
		try:
			self.scan_router()
		except (OSError, subprocess.SubprocessError, ValueError) as error:
			self._show_message("error", "Не удалось определить подсеть", str(error))
			return
		try:
			network = validate_local_scan_network(self.scan_range_value.get().strip(), self.get_subnet())
		except ValueError as error:
			self._show_message("info", "Диапазон недоступен", str(error))
			return

		hosts = [str(ip) for ip in network.hosts()]
		self.scan_range_value.set(str(network))
		gateway = self.router_info.get("gateway", "")
		self.network_subnet = str(network)
		self.subnet_label.set(f"Подсеть: {network} · узлов: {len(hosts)}")
		self.network_scan_running = True
		self._set_widget_text(self.scan_network_button, "Сканирование…", state="disabled")
		self.status.set("Сканирование локальной подсети началось")
		self._fill_tree(self.network_tree, (), "Сканирование в процессе")

		thread = threading.Thread(target=self._network_scan_worker, args=(hosts, gateway), daemon=True)
		thread.start()

	def trace_selected_route(self):
		selection = self.network_tree.selection()
		if not selection:
			self._show_message("info", "Узел не выбран", "Выберите найденный локальный IP-адрес в таблице.")
			return
		values = self.network_tree.item(selection[0], "values")
		if not values:
			return
		target = values[0]
		try:
			target_ip = ipaddress.IPv4Address(target)
			network = validate_local_scan_network(self.network_subnet, self.get_subnet())
		except (ipaddress.AddressValueError, ValueError) as error:
			self._show_message("error", "Трассировка недоступна", str(error))
			return
		if target not in {device.get("ip") for device in self.network_hosts} or target_ip not in network:
			self._show_message("error", "Трассировка ограничена", "Разрешена только трассировка к найденному узлу текущей локальной подсети.")
			return

		window = tk.Toplevel(self.root)
		window.title(self._tr(f"Трассировка до {target}"))
		window.geometry("720x420")
		output = tk.Text(window, bg=PANEL, fg=FG, insertbackground=FG, wrap="word")
		scrollbar = ttk.Scrollbar(window, orient="vertical", command=output.yview)
		output.configure(yscrollcommand=scrollbar.set)
		output.pack(side="left", fill="both", expand=True, padx=(12, 0), pady=12)
		scrollbar.pack(side="right", fill="y", padx=(0, 12), pady=12)
		output.insert("end", self._tr(f"Трассировка внутри локальной сети до {target}...\n"))
		output.configure(state="disabled")
		self._translate_widget_tree(window)
		self._set_widget_text(self.trace_route_button, "Трассировка…", state="disabled")
		self.status.set(f"Трассировка локального маршрута до {target}")
		thread = threading.Thread(
			target=self._trace_route_worker,
			args=(target, window, output),
			daemon=True,
		)
		thread.start()

	def _trace_route_worker(self, target, window, output):
		try:
			if platform.system() == "Windows":
				command = ["tracert", "-d", "-4", "-h", "8", "-w", "500", target]
			else:
				traceroute = shutil.which("traceroute") or shutil.which("tracepath")
				if not traceroute:
					raise OSError("Утилита traceroute/tracepath не установлена.")
				command = (
					[traceroute, "-n", "-m", "8", "-w", "1", target]
					if os.path.basename(traceroute) == "traceroute"
					else [traceroute, "-n", "-m", "8", target]
				)
			result = subprocess.run(
				command,
				capture_output=True,
				text=True,
				encoding="utf-8",
				errors="replace",
				timeout=14,
			)
			result_text = result.stdout or result.stderr or "Команда трассировки не вернула данных."
		except (OSError, subprocess.SubprocessError) as error:
			result_text = f"Не удалось выполнить трассировку: {error}"
		self._post_to_ui(lambda: self._finish_route_trace(window, output, target, result_text))

	def _finish_route_trace(self, window, output, target, result_text):
		try:
			if window.winfo_exists():
				output.configure(state="normal")
				output.delete("1.0", "end")
				output.insert("end", result_text)
				output.configure(state="disabled")
			self._set_widget_text(self.trace_route_button, "Трассировка выбранного IP", state="normal")
			self.status.set(f"Трассировка до {target} завершена")
		except tk.TclError:
			pass

	def open_network_graph(self):
		if not self.network_hosts:
			self._show_message("info", "Нет данных", "Сначала выполните сканирование локальной подсети.")
			return
		GraphWindow(
			self.root,
			self.network_hosts,
			gateway=self.router_info.get("gateway", ""),
			subnet=self.network_subnet,
			app=self,
		)

	def _network_scan_worker(self, hosts, gateway):
		arp_mapping = self.parse_arp()
		latencies = {}
		with ThreadPoolExecutor(max_workers=64) as executor:
			futures = {executor.submit(self.ping_host, ip): ip for ip in hosts}
			for future in as_completed(futures):
				ip = futures[future]
				try:
					latencies[ip] = future.result()
				except (OSError, subprocess.SubprocessError, TimeoutError):
					latencies[ip] = None

		arp_mapping["gateway"] = gateway
		active_ips = {
			ip for ip, latency in latencies.items()
			if latency is not None or ip in arp_mapping
		}
		devices = []
		with ThreadPoolExecutor(max_workers=24) as executor:
			futures = {
				executor.submit(
					self.identify_local_host,
					ip,
					latencies.get(ip),
					arp_mapping,
					gateway,
				): ip
				for ip in active_ips
			}
			for future in as_completed(futures):
				try:
					device = future.result()
					if device:
						if device["ip"] == gateway:
							device["role"] = "Маршрутизатор"
						devices.append(device)
				except (OSError, socket.timeout, TimeoutError, subprocess.SubprocessError):
					continue

		devices.sort(key=lambda device: ipaddress.IPv4Address(device["ip"]))
		self._post_to_ui(lambda: self._network_scan_finished(devices))

	def _network_scan_finished(self, devices):
		self.network_hosts = devices
		self._fill_tree(self.network_tree, devices, "Активные устройства не найдены")
		self.device_metric.set(str(len(devices)))
		self.network_scan_running = False
		self._set_widget_text(self.scan_network_button, "Сканировать локальную сеть", state="normal")
		self.status.set(f"Сетевое сканирование завершено: найдено устройств {len(devices)}")
		if self.iot_scan_requested:
			self._show_iot_devices()

	@staticmethod
	def get_iot_match(device):
		role = device.get("role", "")
		role_lower = role.lower()
		vendor = device.get("vendor", "")
		hostname = device.get("hostname") or device.get("netbios_name", "")
		hostname_lower = hostname.lower()
		ports = device.get("ports", "")
		evidence = []

		role_markers = ("iot", "умное устройство", "умный дом", "ip-камера", "smart tv", "медиаприставка", "видеосистема", "колонка", "аудиосистема", "датчик сигнализации")
		vendor_markers = {"Espressif", "Xiaomi", "Philips", "Nest Labs", "Google"}
		hostname_markers = ("camera", "cam-", "esp", "iot", "sensor", "thermostat", "bulb", "plug", "chromecast", "homeassistant", "alexa", "tv-", "speaker", "soundbar", "sonos", "alarm", "motion", "smoke", "колонка", "сигнализац")

		if any(marker in role_lower for marker in role_markers):
			evidence.append(f"тип: {role}")
		if vendor in vendor_markers:
			evidence.append(f"производитель: {vendor}")
		if any(marker in hostname_lower for marker in hostname_markers):
			evidence.append(f"имя хоста: {hostname}")
		if "554/" in ports or "5000/UPnP" in ports:
			evidence.append("обнаружен профильный сервис")

		if not evidence:
			return None
		if any(marker in role_lower for marker in ("ip-камера", "умное устройство", "iot", "умный дом", "колонка", "аудиосистема", "датчик сигнализации")):
			confidence = "высокая" if len(evidence) > 1 else "средняя"
		elif vendor in vendor_markers and ("554/" in ports or any(marker in hostname_lower for marker in hostname_markers)):
			confidence = "высокая"
		elif len(evidence) > 1:
			confidence = "средняя"
		else:
			confidence = "низкая"
		category = role if role else "Вероятное IoT-устройство"
		return {"category": category, "confidence": confidence, "evidence": "; ".join(evidence)}

	def scan_iot_devices(self):
		if self.network_scan_running:
			return
		self.iot_scan_requested = True
		self._set_widget_text(self.iot_scan_button, "Сканирование локальной сети…", state="disabled")
		self.iot_summary.set("Ищем вероятные IoT-устройства в подключённой подсети")
		self.scan_network()
		if not self.network_scan_running:
			self.iot_scan_requested = False
			self._set_widget_text(self.iot_scan_button, "Искать IoT в локальной сети", state="normal")

	def _show_iot_devices(self):
		self.iot_devices = []
		for device in self.network_hosts:
			match = self.get_iot_match(device)
			if match:
				self.iot_devices.append({**device, **match})
		self._fill_tree(self.iot_tree, self.iot_devices, "IoT-устройства не найдены")
		self.iot_summary.set(f"Вероятных IoT-устройств: {len(self.iot_devices)} · проверена подсеть {self.network_subnet or 'локальной сети'}")
		self.iot_scan_requested = False
		self._set_widget_text(self.iot_scan_button, "Искать IoT в локальной сети", state="normal")
		self.status.set(f"Поиск IoT завершён: найдено кандидатов {len(self.iot_devices)}")

	def scan_vulnerabilities(self):
		if not self.network_hosts:
			self._show_message("info", "Нет данных", "Сначала выполните сканирование локальной сети.")
			return
		if self.vulnerability_scan_running:
			return
		self.vulnerability_scan_running = True
		self._set_widget_text(self.scan_vulnerability_button, "Аудит уязвимостей…", state="disabled")
		self.status.set("Выполняется локальная проверка уязвимостей")
		thread = threading.Thread(target=self._vulnerability_scan_worker, daemon=True)
		thread.start()

	def _vulnerability_scan_worker(self):
		arp_mapping = self.parse_arp()
		gateway = self.router_info.get("gateway", "")
		arp_mapping["gateway"] = gateway
		updated = list(self.network_hosts)

		def inspect_device(index_device):
			index, device = index_device
			if device["status"] != "Активно":
				return index, device
			try:
				tested = self.inspect_host(device["ip"], arp_mapping)
				tested["mac"] = tested.get("mac") or device.get("mac", "")
				tested["hostname"] = tested.get("hostname") or device.get("hostname", "")
				tested["netbios_name"] = device.get("netbios_name", "")
				tested["source"] = device.get("source", "")
				tested["vendor"] = tested.get("vendor") or device.get("vendor", "Неизвестно")
				return index, tested
			except (OSError, socket.timeout, TimeoutError):
				return index, device

		with ThreadPoolExecutor(max_workers=16) as executor:
			results = executor.map(
				inspect_device,
				enumerate(self.network_hosts),
			)
			for index, device in results:
				updated[index] = device
		self._post_to_ui(lambda: self._vulnerability_scan_finished(updated))

	def _vulnerability_scan_finished(self, devices):
		self.network_hosts = devices
		self._fill_tree(self.network_tree, devices, "Активные устройства не найдены")
		self.vulnerability_scan_running = False
		self._set_widget_text(self.scan_vulnerability_button, "Сканировать уязвимости", state="normal")
		risk_count = sum(device.get("risk") not in ("низкий", "") for device in devices)
		self.status.set(f"Проверка уязвимостей завершена: признаков риска у {risk_count} устройств")

	def run_security_audit(self):
		if self.vulnerability_scan_running or self.hidden_scan_running:
			return
		self.security_summary.set("ПОЛНЫЙ АУДИТ: ЗАПУЩЕН")
		self.scan_hidden_devices()
		if self.network_hosts:
			self.scan_vulnerabilities()
		else:
			self.status.set("Запустите сканирование сети перед аудитом уязвимостей")

	def scan_hidden_devices(self):
		if self.hidden_scan_running:
			return
		try:
			self.scan_router()
		except (OSError, subprocess.SubprocessError, ValueError) as error:
			self._show_message("error", "Поиск скрытых устройств невозможен", str(error))
			return
		try:
			network = validate_local_scan_network(self.scan_range_value.get().strip(), self.get_subnet())
		except ValueError as error:
			self._show_message("info", "Подсеть недоступна", str(error))
			return
		self.hidden_scan_running = True
		self._set_widget_text(self.hidden_scan_button, "Поиск скрытых…", state="disabled")
		self.status.set("Поиск скрытых устройств по ARP и ответам сети начался")
		thread = threading.Thread(target=self._hidden_scan_worker, args=(network,), daemon=True)
		thread.start()

	def _hidden_scan_worker(self, network):
		arp_mapping = self.parse_arp()
		known_ips = {device["ip"] for device in self.network_hosts}
		known_ips.add(self.router_info.get("ipv4", ""))
		known_ips.add(self.router_info.get("gateway", ""))
		hosts = {str(ip) for ip in network.hosts()}
		candidates = []
		for ip, mac in arp_mapping.items():
			if ip not in hosts or ip in known_ips:
				continue
			if mac.upper() in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
				continue
			candidates.append((ip, mac))

		def inspect_hidden(item):
			ip, mac = item
			latency = self.ping_host(ip)
			vendor = WifiViewer.get_vendor(mac)
			details = "MAC есть в ARP, но узел отсутствует в обычной таблице сканирования"
			if latency is not None:
				details += "; ping отвечает, но подробная проверка не обнаружила открытые порты"
			return {
				"ip": ip,
				"mac": mac,
				"source": "ARP",
				"visibility": "ping отвечает" if latency is not None else "ARP-only",
				"vendor": vendor,
				"risk": "средний" if latency is not None else "низкий",
				"details": details,
			}

		with ThreadPoolExecutor(max_workers=32) as executor:
			hidden = list(executor.map(inspect_hidden, candidates))
		self._post_to_ui(lambda: self._hidden_scan_finished(hidden))

	def _hidden_scan_finished(self, hidden):
		self.hidden_hosts = hidden
		self._fill_tree(self.hidden_tree, hidden, "Скрытые устройства не обнаружены")
		self.hidden_scan_running = False
		self._set_widget_text(self.hidden_scan_button, "Поиск скрытых устройств", state="normal")
		critical = sum(device.get("risk") in ("высокий", "критический") for device in self.network_hosts)
		self.security_summary.set(f"АУДИТ ЗАВЕРШЁН · Риск-узлов: {critical} · Скрытых: {len(hidden)}")
		self.status.set(f"Поиск скрытых устройств завершён: найдено {len(hidden)} узлов")

	def start_bluetooth_scan(self):
		if self.bluetooth_running:
			return
		if os.name != "nt":
			self._show_message("error", "Bluetooth недоступен", "BLE-сканирование доступно только в Windows.")
			return
		self.bluetooth_devices = []
		self._fill_tree(
			self.bluetooth_ad_table,
			(),
			"Ожидание BLE Advertising Data",
		)
		self.bluetooth_running = True
		self.bluetooth_session += 1
		session = self.bluetooth_session
		self.bluetooth_stop_event = threading.Event()
		self._set_widget_text(self.bluetooth_start_button, "Сканирование BLE…", state="disabled")
		self.bluetooth_status.set("BLE scan активен · ожидаются Advertising Data")
		threading.Thread(
			target=self._bluetooth_worker,
			args=(session, self.bluetooth_stop_event),
			daemon=True,
		).start()

	def stop_bluetooth_scan(self):
		if getattr(self, "bluetooth_stop_event", None) is not None:
			self.bluetooth_stop_event.set()
		if getattr(self, "bluetooth_running", False):
			self.bluetooth_running = False
			self.bluetooth_session += 1
			if hasattr(self, "bluetooth_start_button"):
				self._set_widget_text(self.bluetooth_start_button, "Начать BLE-сканирование", state="normal")
			if hasattr(self, "bluetooth_status"):
				self.bluetooth_status.set("BLE-модуль остановлен")

	def _bluetooth_worker(self, session, stop_event):
		script = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
[Windows.Foundation.IAsyncOperation`1, Windows.Foundation, ContentType=WindowsRuntime] | Out-Null
[Windows.Storage.Streams.DataReader, Windows.Storage.Streams, ContentType=WindowsRuntime] | Out-Null
$watcher = [Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher]::new()
$watcher.ScanningMode = [Windows.Devices.Bluetooth.Advertisement.BluetoothLEScanningMode]::Active
$watcher.Received.Add({
	param($sender, $eventArgs)
	try {
		$addressPairs = @()
		$hexAddress = $eventArgs.BluetoothAddress.ToString("X12")
		for ($i = 10; $i -ge 0; $i -= 2) {
			$addressPairs += $hexAddress.Substring($i, 2)
		}
		$address = $addressPairs -join ":"
		$parts = New-Object System.Collections.Generic.List[string]
		foreach ($section in $eventArgs.Advertisement.DataSections) {
			$reader = [Windows.Storage.Streams.DataReader]::FromBuffer($section.Data)
			$payload = New-Object byte[] $section.Data.Length
			$reader.ReadBytes([byte[]]$payload)
			$reader.Dispose()
			$full = New-Object byte[] ($payload.Length + 2)
			$full[0] = [byte]($payload.Length + 1)
			$full[1] = [byte]$section.DataType
			[Array]::Copy($payload, 0, $full, 2, $payload.Length)
			$parts.Add((($full | ForEach-Object { $_.ToString("X2") }) -join " "))
		}
		foreach ($manufacturer in $eventArgs.Advertisement.ManufacturerData) {
			$reader = [Windows.Storage.Streams.DataReader]::FromBuffer($manufacturer.Data)
			$data = New-Object byte[] $manufacturer.Data.Length
			$reader.ReadBytes([byte[]]$data)
			$reader.Dispose()
			$full = New-Object byte[] ($data.Length + 4)
			$full[0] = [byte]($data.Length + 3)
			$full[1] = 0xFF
			[Array]::Copy([BitConverter]::GetBytes([uint16]$manufacturer.CompanyId), 0, $full, 2, 2)
			[Array]::Copy($data, 0, $full, 4, $data.Length)
			$parts.Add((($full | ForEach-Object { $_.ToString("X2") }) -join " "))
		}
		$raw = ($parts -join " ")
		$record = [ordered]@{
			address=$address
			address_type=$eventArgs.BluetoothAddressType.ToString()
			name=$eventArgs.Advertisement.LocalName
			rssi=[int]$eventArgs.RawSignalStrengthInDBm
			raw_hex=$raw
			flags=$eventArgs.Advertisement.Flags.ToString()
		}
		[Console]::WriteLine(($record | ConvertTo-Json -Compress -Depth 5))
	} catch {
		[Console]::WriteLine((@{error=$_.Exception.Message} | ConvertTo-Json -Compress))
	}
})
$watcher.Start()
try {
	while ($true) { Start-Sleep -Milliseconds 250 }
} finally {
	$watcher.Stop()
}
'''
		try:
			process = subprocess.Popen(
				["powershell.exe", "-NoProfile", "-STA", "-Command", script],
				stdout=subprocess.PIPE,
				stderr=subprocess.PIPE,
				text=True,
				encoding="utf-8",
				errors="replace",
			)
			setattr(self, "bluetooth_process", process)
			for line in iter(process.stdout.readline, ""):
				if stop_event.is_set() or session != self.bluetooth_session:
					break
				line = line.strip()
				if not line:
					continue
				try:
					record = json.loads(line)
				except json.JSONDecodeError:
					continue
				if "error" in record:
					self._post_to_ui(
						lambda error=record["error"]: self.bluetooth_status.set(f"BLE-ошибка: {error}")
					)
					continue
				self._post_to_ui(lambda item=record: self._update_bluetooth_device(item))
			process.terminate()
		except (OSError, subprocess.SubprocessError) as error:
			self._post_to_ui(
				lambda message=str(error): self.bluetooth_status.set(f"Не удалось запустить BLE: {message}")
			)
		finally:
			process = getattr(self, "bluetooth_process", None)
			if process is not None:
				try:
					process.terminate()
				except OSError:
					pass
				setattr(self, "bluetooth_process", None)
			if session == self.bluetooth_session:
				self._post_to_ui(self._finish_bluetooth_scan)

	def _update_bluetooth_device(self, record):
		address = str(record.get("address", "")).strip()
		if not address:
			return
		raw_hex = str(record.get("raw_hex", "")).strip()
		parsed = parse_ble_advertising_data(raw_hex)
		flags = record.get("flags", "0")
		flag_descriptions = []
		for item in parsed:
			if item.get("type") == "Flags":
				flag_descriptions.append(item.get("description", ""))
		if flag_descriptions:
			flags = " · ".join(value for value in flag_descriptions if value)
		company = "Не определён"
		for item in parsed:
			if item.get("company_id"):
				company = item.get("description", company)
				break
		address_type = str(record.get("address_type", ""))
		privacy = classify_ble_mac(address)
		if address_type.lower() == "random":
			privacy = f"{privacy} · random address"
		device = {
			"address": address,
			"address_type": address_type or "неизвестно",
			"name": record.get("name") or "Без имени",
			"rssi": format_rssi(record.get("rssi")),
			"rssi_value": record.get("rssi", -127),
			"company": company,
			"privacy": privacy,
			"flags": flags or "Флаги не объявлены",
			"raw_hex": raw_hex,
			"ad_data": parsed,
		}
		index = next((i for i, item in enumerate(self.bluetooth_devices) if item["address"] == address), None)
		if index is None:
			self.bluetooth_devices.append(device)
		else:
			self.bluetooth_devices[index] = device
		self.bluetooth_devices.sort(key=lambda item: item.get("rssi_value", -127), reverse=True)
		self._fill_tree(
			self.bluetooth_ad_table,
			[
				{
					key: item.get(key, "")
					for key in ("address", "address_type", "name", "rssi", "company", "privacy", "flags", "raw_hex")
				}
				for item in self.bluetooth_devices
			],
			"BLE-устройства не обнаружены",
		)
		self.bluetooth_status.set(f"BLE scan активен · устройств: {len(self.bluetooth_devices)}")
		self.draw_bluetooth_radar()

	def _finish_bluetooth_scan(self):
		if getattr(self, "bluetooth_running", False):
			self.bluetooth_running = False
			self._set_widget_text(self.bluetooth_start_button, "Начать BLE-сканирование", state="normal")
			self.bluetooth_status.set(f"BLE-сканирование остановлено · устройств: {len(self.bluetooth_devices)}")

	def draw_bluetooth_radar(self):
		canvas = getattr(self, "bluetooth_radar", None)
		if canvas is None:
			return
		canvas.delete("all")
		width = max(canvas.winfo_width(), 420)
		height = max(canvas.winfo_height(), 260)
		center_x = width / 2
		center_y = height / 2
		radius = max(60, min(width, height) * 0.38)
		canvas.create_oval(center_x - radius, center_y - radius, center_x + radius, center_y + radius,
						   outline=CYAN, width=1)
		for scale in (0.25, 0.5, 0.75):
			canvas.create_oval(
				center_x - radius * scale, center_y - radius * scale,
				center_x + radius * scale, center_y + radius * scale,
				outline=GRID, width=1,
			)
		canvas.create_line(center_x - radius, center_y, center_x + radius, center_y, fill=GRID)
		canvas.create_line(center_x, center_y - radius, center_x, center_y + radius, fill=GRID)
		canvas.create_oval(center_x - 5, center_y - 5, center_x + 5, center_y + 5,
						   fill=ACCENT, outline=CYAN)
		canvas.create_text(center_x, center_y + 11, text="LOCAL", fill=CYAN,
						   font=("Consolas", 7, "bold"))
		for index, device in enumerate(self.bluetooth_devices[:40]):
			try:
				rssi = int(device["rssi_value"])
			except (TypeError, ValueError):
				rssi = -127
			distance = max(0.12, min(1.0, (rssi + 100) / 50))
			angle = (index * 137.508) * math.pi / 180
			x = center_x + math.cos(angle) * radius * distance
			y = center_y + math.sin(angle) * radius * distance
			color = ACCENT if distance > 0.75 else CYAN if distance > 0.45 else MUTED
			canvas.create_line(center_x, center_y, x, y, fill=GRID, dash=(3, 3))
			canvas.create_oval(x - 8, y - 8, x + 8, y + 8, fill=PANEL, outline=color, width=2,
							   tags=(f"ble_{index}",))
			canvas.create_text(x, y - 14, text=f"{rssi}", fill=color, font=("Consolas", 7, "bold"),
							   tags=(f"ble_{index}",))
			address = device["address"]
			canvas.tag_bind(f"ble_{index}", "<Button-1>",
							lambda _event, target=address: self.select_bluetooth_device(target))

	def select_bluetooth_device(self, address):
		for index, item in enumerate(self.bluetooth_devices):
			if item["address"] == address:
				self.bluetooth_ad_table.selection_set(self.bluetooth_ad_table.get_children()[index])
				self.bluetooth_ad_table.see(self.bluetooth_ad_table.get_children()[index])
				break

	def on_bluetooth_selected(self, _event=None):
		selection = self.bluetooth_ad_table.selection()
		if not selection:
			return
		values = self.bluetooth_ad_table.item(selection[0], "values")
		if not values:
			return
		address = values[0]
		device = next((item for item in self.bluetooth_devices if item["address"] == address), None)
		if device is None:
			return
		sections = []
		for item in device.get("ad_data", []):
			sections.append(
				f"{item.get('type_hex', '--')} {item.get('type', '')} "
				f"| HEX: {item.get('hex', '') or '—'} "
				f"| {item.get('description', '')}"
			)
		self.bluetooth_status.set(
			f"{address} · {device['name']} · {device['rssi']} · "
			f"ПРОИЗВОДИТЕЛЬ: {device['company']} · "
			f"RAW: {device['raw_hex'] or '—'}"
		)

	def audit_selected_gatt(self):
		selection = self.bluetooth_ad_table.selection()
		if not selection:
			self._show_message("info", "BLE-узел не выбран", "Выберите устройство в таблице BLE.")
			return
		values = self.bluetooth_ad_table.item(selection[0], "values")
		if not values:
			return
		address = values[0]
		threading.Thread(
			target=self._gatt_audit_worker,
			args=(address,),
			daemon=True,
		).start()
		self.bluetooth_status.set(f"Аудит GATT запущен для {address}")

	def _gatt_audit_worker(self, address):
		clean_address = address.replace(":", "").replace("-", "")
		if not re.fullmatch(r"[0-9A-Fa-f]{12}", clean_address):
			self._post_to_ui(
				lambda: self._show_message(
					"error", "Неверный BLE-адрес", "Выбранный адрес не является 48-битным BLE-адресом."
				)
			)
			return
		reversed_hex = "".join(clean_address[index:index + 2] for index in range(10, -2, -2))
		script = r'''
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
function AwaitOperation($operation) {
	$netTask = $operation.AsTask()
	$netTask.Wait()
	return $netTask.Result
}
''' + f"$BluetoothAddressHex = '{reversed_hex}'\n" + r'''
$address = [Convert]::ToUInt64($BluetoothAddressHex, 16)
$device = AwaitOperation ([Windows.Devices.Bluetooth.BluetoothLEDevice]::FromBluetoothAddressAsync($address))
if ($null -eq $device) {
	Write-Output '{"error":"BLE-устройство недоступно или вышло из зоны действия"}'
	exit
}
$servicesResult = AwaitOperation ($device.GetGattServicesAsync([Windows.Devices.Bluetooth.GenericAttributeProfile.BluetoothCacheMode]::Uncached))
if ($servicesResult.Status.ToString() -ne "Success") {
	Write-Output (@{error="GATT Status: " + $servicesResult.Status.ToString()} | ConvertTo-Json -Compress)
	exit
}
$services = @()
foreach ($service in $servicesResult.Services) {
	$characteristics = @()
	try {
		$charsResult = AwaitOperation ($service.GetCharacteristicsAsync([Windows.Devices.Bluetooth.GenericAttributeProfile.BluetoothCacheMode]::Uncached))
		foreach ($characteristic in $charsResult.Characteristics) {
			$characteristics += @{uuid=$characteristic.Uuid.ToString()}
		}
	} catch {
		$characteristics += @{uuid="неизвестно";error=$_.Exception.Message}
	}
	$services += @{uuid=$service.Uuid.ToString();characteristics=$characteristics}
}
$device.Dispose()
[Console]::WriteLine((@{address=$BluetoothAddressHex;services=$services} | ConvertTo-Json -Compress -Depth 8))
'''
		try:
			result = subprocess.run(
				["powershell.exe", "-NoProfile", "-STA", "-ExecutionPolicy", "Bypass", "-Command",
				 script],
				capture_output=True,
				text=True,
				encoding="utf-8",
				errors="replace",
				timeout=20,
			)
			output = result.stdout.strip()
			payload = json.loads(output) if output else {"error": "PowerShell не вернул результат GATT"}
		except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
			payload = {"error": str(error)}
		self._post_to_ui(lambda: self._finish_gatt_audit(address, payload))

	def _finish_gatt_audit(self, address, payload):
		if payload.get("error"):
			self._show_message("error", "GATT-аудит не выполнен", payload["error"])
			self.bluetooth_status.set(f"GATT-аудит {address}: ошибка")
			return
		self.bluetooth_gatt_services = payload.get("services", [])
		lines = [f"GATT-аудит {address}", f"Сервисов: {len(self.bluetooth_gatt_services)}"]
		for service in self.bluetooth_gatt_services:
			lines.append(f"СЕРВИС {service.get('uuid', 'неизвестно')}")
			for characteristic in service.get("characteristics", []):
				lines.append(f"  ХАРАКТЕРИСТИКА {characteristic.get('uuid', 'неизвестно')}")
		window = tk.Toplevel(self.root)
		window.title(self._tr(f"GATT-аудит · {address}"))
		window.geometry("720x460")
		window.configure(bg=BG)
		text = tk.Text(window, bg=PANEL, fg=FG, insertbackground=CYAN, font=("Consolas", 9),
					   wrap="word", highlightthickness=1, highlightbackground=BORDER)
		scrollbar = ttk.Scrollbar(window, orient="vertical", command=text.yview)
		text.configure(yscrollcommand=scrollbar.set)
		text.insert("1.0", self._tr("\n".join(lines)))
		text.configure(state="disabled")
		text.pack(side="left", fill="both", expand=True, padx=(12, 0), pady=12)
		scrollbar.pack(side="right", fill="y", padx=(0, 12), pady=12)
		self._translate_widget_tree(window)
		self.bluetooth_status.set(f"GATT-аудит {address}: сервисов {len(self.bluetooth_gatt_services)}")

	def export_bluetooth(self):
		if not self.bluetooth_devices:
			self._show_message("info", "Нет данных BLE", "Сначала выполните сканирование Bluetooth LE.")
			return
		path = self._file_dialog(filedialog.asksaveasfilename,
			parent=self.root,
			title="Экспорт отчёта BLE",
			defaultextension=".csv",
			filetypes=(("CSV", "*.csv"), ("JSON", "*.json"), ("Текстовый отчёт", "*.txt"), ("XML", "*.xml"), ("HTML", "*.html")),
		)
		if not path:
			return
		payload = {
			"scanned_at": datetime.now().isoformat(timespec="seconds"),
			"devices": self.bluetooth_devices,
			"gatt_services": self.bluetooth_gatt_services,
		}
		try:
			if path.lower().endswith(".csv"):
				fields = ("address", "address_type", "name", "rssi", "company", "privacy", "flags", "raw_hex")
				with open(path, "w", encoding="utf-8-sig", newline="") as report:
					writer = csv.DictWriter(report, fieldnames=fields, extrasaction="ignore")
					writer.writeheader()
					writer.writerows(self.bluetooth_devices)
			elif path.lower().endswith(".txt"):
				with open(path, "w", encoding="utf-8") as report:
					report.write("ОТЧЁТ BLE-SCANNER\n")
					report.write(f"Дата: {payload['scanned_at']}\nУстройств: {len(self.bluetooth_devices)}\n\n")
					for device in self.bluetooth_devices:
						report.write(
							f"{device['address']} | {device['name']} | {device['rssi']} | "
							f"{device['company']} | {device['privacy']}\n"
						)
						report.write(f"Тип: {device['address_type']} | Флаги: {device['flags']} | RAW: {device['raw_hex']}\n\n")
			elif path.lower().endswith((".xml", ".html")):
				write_structured_report(path, "Отчёт Bluetooth LE", payload)
			else:
				with open(path, "w", encoding="utf-8") as report:
					json.dump(payload, report, ensure_ascii=False, indent=2)
			self._record_download(path)
			self.bluetooth_status.set(f"Отчёт BLE сохранён: {path}")
		except OSError as error:
			self._show_message("error", "Ошибка экспорта BLE", str(error))

	def export_security(self):
		path = self._file_dialog(filedialog.asksaveasfilename,
			parent=self.root,
			title="Экспорт отчёта безопасности",
			defaultextension=".json",
			filetypes=(
				("JSON", "*.json"),
				("CSV", "*.csv"),
				("Текстовый отчёт", "*.txt"),
				("XML", "*.xml"),
				("HTML", "*.html"),
			),
		)
		if not path:
			return
		try:
			payload = {
				"scanned_at": datetime.now().isoformat(timespec="seconds"),
				"subnet": str(self.get_subnet()),
				"security_summary": self.security_summary.get(),
				"network_devices": self.network_hosts,
				"hidden_devices": self.hidden_hosts,
				"bandwidth_samples": self.bandwidth_samples,
			}
			if path.lower().endswith(".csv"):
				with open(path, "w", encoding="utf-8-sig", newline="") as csv_file:
					fields = ("ip", "mac", "source", "visibility", "vendor", "risk", "details")
					writer = csv.DictWriter(csv_file, fieldnames=fields)
					writer.writeheader()
					writer.writerows(self.hidden_hosts)
			elif path.lower().endswith(".txt"):
				with open(path, "w", encoding="utf-8") as report:
					report.write("ОТЧЁТ БЕЗОПАСНОСТИ И АУДИТА\n")
					report.write(f"Дата: {payload['scanned_at']}\nПодсеть: {payload['subnet']}\n")
					report.write(f"Сводка: {payload['security_summary']}\n\n")
					report.write("СКАНИРОВАННЫЕ УСТРОЙСТВА\n")
					for device in self.network_hosts:
						report.write(f"{device['ip']} | MAC {device.get('mac', '')} | Тип {device.get('role', '')} | Риск {device.get('risk', 'низкий')}\n")
						report.write(f"  {device.get('findings', '')}\n")
					report.write("\nСКРЫТЫЕ УСТРОЙСТВА\n")
					for item in self.hidden_hosts:
						report.write(f"{item['ip']} | MAC {item['mac']} | Видимость {item['visibility']} | Риск {item['risk']}\n")
						report.write(f"  {item['details']}\n")
			elif path.lower().endswith((".xml", ".html")):
				write_structured_report(path, "Отчёт безопасности", payload)
			else:
				with open(path, "w", encoding="utf-8") as json_file:
					json.dump(payload, json_file, ensure_ascii=False, indent=2)
			self._record_download(path)
			self.status.set(f"Отчёт безопасности экспортирован: {path}")
		except OSError as error:
			self._show_message("error", "Ошибка экспорта", str(error))

	def export_network(self):
		if not self.network_hosts:
			self._show_message("info", "Нет данных", "Сначала выполните сканирование локальной сети.")
			return
		path = self._file_dialog(filedialog.asksaveasfilename,
			parent=self.root,
			title="Экспорт списка сети",
			defaultextension=".csv",
			filetypes=(
				("CSV", "*.csv"),
				("Текстовый отчёт", "*.txt"),
				("JSON", "*.json"),
				("XML", "*.xml"),
				("HTML", "*.html"),
			),
		)
		if not path:
			return
		try:
			payload = {
				"scanned_at": datetime.now().isoformat(timespec="seconds"),
				"subnet": str(self.get_subnet()),
				"devices": self.network_hosts,
				"bandwidth_samples": self.bandwidth_samples,
			}
			if path.lower().endswith(".csv"):
				with open(path, "w", encoding="utf-8-sig", newline="") as csv_file:
					writer = csv.DictWriter(csv_file, fieldnames=("ip", "mac", "hostname", "status", "latency", "ports", "vendor", "role", "confidence", "risk", "findings"))
					writer.writeheader()
					writer.writerows(self.network_hosts)
			elif path.lower().endswith(".txt"):
				with open(path, "w", encoding="utf-8") as report:
					report.write(f"Отчёт о локальной сети\nДата сканирования: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\nПодсеть: {self.get_subnet()}\nНайдено устройств: {len(self.network_hosts)}\n\n")
					for device in self.network_hosts:
						report.write(
							f"IP: {device['ip']}\n"
							f"MAC: {device['mac'] or 'неизвестно'}\n"
							f"Имя хоста: {device['hostname'] or 'неизвестно'}\n"
							f"Статус: {device['status']}\n"
							f"Задержка: {device['latency']}\n"
							f"Открытые порты: {device['ports']}\n"
							f"Производитель: {device.get('vendor', 'Неизвестно')}\n"
							f"Тип узла: {device['role']}\n"
							f"Уверенность: {device.get('confidence', 'низкая')}\n"
							f"Риск: {device.get('risk', 'низкий')}\n"
							f"Найдены риски: {device.get('findings', 'Не проверено')}\n"
							"-" * 48 + "\n"
						)
			elif path.lower().endswith((".xml", ".html")):
				write_structured_report(path, "Отчёт о локальной сети", payload)
			else:
				with open(path, "w", encoding="utf-8") as json_file:
					json.dump(payload, json_file, ensure_ascii=False, indent=2)
			self._record_download(path)
			self.status.set(f"Список сети экспортирован: {path}")
		except OSError as error:
			self._show_message("error", "Ошибка экспорта", str(error))

	def export_wifi(self):
		if not self.networks and not self.interfaces:
			self._show_message("info", "Нет данных", "Сначала выполните сканирование Wi-Fi.")
			return
		path = self._file_dialog(filedialog.asksaveasfilename,
			parent=self.root,
			title="Экспорт информации о Wi-Fi",
			defaultextension=".csv",
			filetypes=(
				("CSV сетей", "*.csv"),
				("Текстовый отчёт", "*.txt"),
				("JSON", "*.json"),
				("XML", "*.xml"),
				("HTML", "*.html"),
			),
		)
		if not path:
			return
		try:
			data = {
				"scanned_at": datetime.now().isoformat(timespec="seconds"),
				"networks": self.networks,
				"interfaces": self.interfaces,
				"router": self.router_info,
				"router_clients": self.devices,
				"bandwidth_samples": self.bandwidth_samples,
			}
			if path.lower().endswith(".csv"):
				with open(path, "w", encoding="utf-8-sig", newline="") as csv_file:
					fields = ["ssid", "bssid", "signal", "channel", "radio", "band", "frequency", "network_type", "authentication", "cipher", "wps", "security_assessment"]
					writer = csv.DictWriter(csv_file, fieldnames=fields)
					writer.writeheader()
					for network in self.networks:
						writer.writerow({field: network.get(field, "") for field in fields})
			elif path.lower().endswith(".txt"):
				with open(path, "w", encoding="utf-8") as report:
					report.write(f"Отчёт о Wi-Fi и локальной сети\nДата сканирования: {data['scanned_at']}\n\n")
					report.write("[Роутер]\n")
					for key, value in self.router_info.items():
						report.write(f"{key}: {', '.join(value) if isinstance(value, list) else value}\n")
					report.write("\n[Wi-Fi сети]\n")
					for network in self.networks:
						report.write(
							f"SSID: {network.get('ssid', '')}; BSSID: {network.get('bssid', '')}; "
							f"Сигнал: {network.get('signal', '')}; Канал: {network.get('channel', '')}; "
							f"Радио: {network.get('radio', '')}; Диапазон: {network.get('band', '')}; "
							f"Частота: {network.get('frequency', '')}; Аутентификация: {network.get('authentication', '')}; "
							f"Шифрование: {network.get('cipher', '')}; WPS: {network.get('wps', 'неизвестно')}; "
							f"Оценка защиты: {network.get('security_assessment', classify_wifi_security(network)[0])}\n"
						)
					report.write("\n[Беспроводные интерфейсы]\n")
					for interface in self.interfaces:
						report.write("; ".join(f"{key}: {value}" for key, value in interface.items() if value) + "\n")
					report.write("\n[Устройства сети]\n")
					for device in self.network_hosts:
						report.write("; ".join(f"{key}: {value}" for key, value in device.items()) + "\n")
					report.write("\n[Клиенты из CSV]\n")
					for device in self.devices:
						report.write("; ".join(f"{key}: {value}" for key, value in device.items()) + "\n")
			elif path.lower().endswith((".xml", ".html")):
				write_structured_report(path, "Отчёт о Wi-Fi и локальной сети", data)
			else:
				with open(path, "w", encoding="utf-8") as json_file:
					json.dump(data, json_file, ensure_ascii=False, indent=2)
			self._record_download(path)
			self.status.set(f"Информация о Wi-Fi экспортирована: {path}")
		except OSError as error:
			self._show_message("error", "Ошибка экспорта", str(error))

	def import_csv(self):
		path = self._file_dialog(filedialog.askopenfilename,
			parent=self.root,
			title="Выберите CSV со списком сетей Wi-Fi или клиентов роутера",
			filetypes=(("CSV", "*.csv"), ("Все файлы", "*.*")),
		)
		if not path:
			return
		try:
			headers, rows = read_csv_rows(path)
			fields = normalized_headers(headers)
			if "ssid" in fields:
				if "bssid" not in fields and "mac" in fields:
					fields["bssid"] = fields["mac"]
				networks = []
				for row in rows:
					value = lambda field: (row.get(fields.get(field, ""), "") or "").strip()
					network = {
						"ssid": value("ssid"),
						"bssid": value("bssid"),
						"signal": value("signal"),
						"channel": value("channel"),
						"radio": value("radio"),
						"band": value("band"),
						"frequency": value("frequency"),
						"network_type": "",
						"authentication": value("authentication"),
						"cipher": value("cipher"),
						"wps": value("wps"),
					}
					network["security_assessment"] = classify_wifi_security(network)[0]
					if any(network.values()):
						networks.append(network)
				self.networks = networks
				self._fill_wifi_tree()
				self.network_metric.set(str(len(networks)))
				self.channel_summary.set(summarize_wifi_channels(networks) + " · WPS помечается только при наличии явных данных.")
				self.status.set(f"Загружено Wi-Fi-сетей из CSV: {len(networks)}.")
				return

			if not ("mac" in fields or "ip" in fields):
				raise ValueError("В CSV должны быть столбцы SSID для сетей Wi-Fi либо MAC/IP для клиентов роутера.")
			devices = []
			for row in rows:
				value = lambda field: (row.get(fields.get(field, ""), "") or "").strip()
				name = value("device")
				ip = value("ip")
				mac = value("mac")
				band = value("band") or value("frequency")
				if not any((name, ip, mac, band)):
					continue
				device = {
					"device": name or mac or ip or "Устройство",
					"ip": ip,
					"mac": mac,
					"band": band,
				}
				devices.append(device)
			self.devices = devices
			self._fill_tree(self.device_tree, self.devices, "CSV пока не содержит устройств")
			self.device_metric.set(str(len(self.devices)))
			self.status.set(f"Загружено устройств из локального CSV: {len(self.devices)}.")
		except (OSError, csv.Error, ValueError) as error:
			self._show_message("error", "Ошибка импорта", str(error))

	def _fill_tree(self, tree, rows, empty_message, row_tagger=None):
		tree_key = str(tree)
		for item in tree.get_children():
			self._localized_tree_rows.pop((tree_key, item), None)
		tree.delete(*tree.get_children())
		if not rows:
			source_values = (empty_message,)
			item = tree.insert(
				"",
				"end",
				values=tuple(self._tr(value) for value in source_values),
				tags=("empty",),
			)
			self._localized_tree_rows[(tree_key, item)] = source_values
			return
		for index, row in enumerate(rows):
			if isinstance(row, dict):
				source_row = row
				source_values = tuple(source_row.get(column, "") for column in tree["columns"])
			else:
				source_row = row
				source_values = tuple(row)
			tags = ["odd" if index % 2 else "even"]
			if row_tagger is not None:
				tags.extend(row_tagger(source_row))
			item = tree.insert(
				"",
				"end",
				values=tuple(self._tr(value) for value in source_values),
				tags=tuple(tags),
			)
			self._localized_tree_rows[(tree_key, item)] = source_values

	def open_graph(self):
		if not self.devices:
			self._show_message("info", "Нет данных", "Сначала импортируйте список клиентов из CSV роутера.")
			return
		GraphWindow(self.root, self.devices, app=self)


class GraphWindow:
	def __init__(self, parent, devices, gateway="", subnet="", app=None):
		self.window = tk.Toplevel(parent)
		self.app = app
		self.window.title(self._tr("Карта локальной сети"))
		available_width = max(620, min(960, parent.winfo_screenwidth() - 80))
		available_height = max(480, min(700, parent.winfo_screenheight() - 80))
		self.window.geometry(f"{available_width}x{available_height}")
		self.window.minsize(620, 480)
		self.window.maxsize(parent.winfo_screenwidth(), parent.winfo_screenheight())
		self.window.configure(bg=BG)
		self.devices = devices
		self.gateway = gateway
		self.subnet = subnet
		self.ip_to_device = {}
		for device in devices:
			ip = str(device.get("ip", "") or "").strip()
			if ip:
				self.ip_to_device.setdefault(ip, device)
		ip_addresses = list(self.ip_to_device)
		if gateway and gateway not in ip_addresses:
			ip_addresses.insert(0, gateway)
		self.ip_values = ("Все устройства", *ip_addresses)
		self.selected_ip = tk.StringVar(value="Все устройства")
		self.focus_ip = ""
		self.node_bounds = {}
		self.draw_job = None

		header = ttk.Frame(self.window, padding=(20, 14, 20, 8))
		header.pack(fill="x")
		ttk.Label(header, text="Карта локальной сети", style="Title.TLabel").pack(anchor="w")
		ttk.Label(
			header,
			text=f"{subnet or 'Подсеть неизвестна'} · показана логическая связь через шлюз, а не физические соединения",
			style="Muted.TLabel",
			wraplength=max(320, min(850, available_width - 80)),
		).pack(anchor="w", pady=(3, 8))
		select_row = ttk.Frame(header)
		select_row.pack(fill="x")
		ttk.Label(select_row, text="Выбрать IP:").pack(side="left", padx=(0, 8))
		self.ip_selector = ttk.Combobox(
			select_row,
			textvariable=self.selected_ip,
			values=self.ip_values,
			state="readonly",
			width=22,
		)
		self.ip_selector.pack(side="left")
		self.ip_selector.bind("<<ComboboxSelected>>", self.on_ip_selected)
		self.selection_summary = tk.StringVar(value="Выберите IP в списке или нажмите на карточку устройства.")
		ttk.Label(
			header,
			textvariable=self.selection_summary,
			style="Muted.TLabel",
			wraplength=max(320, min(850, available_width - 80)),
		).pack(anchor="w", pady=(7, 0))

		map_frame = ttk.Frame(self.window, style="Panel.TFrame", padding=1)
		map_frame.pack(fill="both", expand=True, padx=20, pady=(4, 16))
		self.canvas = tk.Canvas(map_frame, bg=PANEL, highlightthickness=0)
		self.canvas.grid(row=0, column=0, sticky="nsew")
		map_frame.rowconfigure(0, weight=1)
		map_frame.columnconfigure(0, weight=1)
		self.canvas.bind("<Configure>", lambda _event: self.schedule_draw())
		if self.app is not None:
			self.app._translate_widget_tree(self.window)
		self.draw()

	def _tr(self, text):
		return self.app._tr(text) if self.app is not None else text

	def schedule_draw(self):
		if self.draw_job is not None:
			self.window.after_cancel(self.draw_job)
		self.draw_job = self.window.after_idle(self._perform_scheduled_draw)

	def _perform_scheduled_draw(self):
		self.draw_job = None
		try:
			self.draw()
		except tk.TclError:
			pass

	def on_ip_selected(self, _event=None):
		ip = self.selected_ip.get()
		self.focus_ip = ip if ip != self._tr("Все устройства") else ""
		if not self.focus_ip:
			self.selection_summary.set("Выберите IP в списке или нажмите на карточку устройства.")
		elif self.focus_ip == self.gateway:
			self.selection_summary.set(f"Шлюз · IP: {self.gateway}")
		else:
			device = self.ip_to_device.get(self.focus_ip, {})
			name = device.get("hostname") or device.get("netbios_name") or device.get("device") or ""
			details = [
				f"IP: {self.focus_ip}",
				f"Имя: {name}" if name else "",
				f"MAC: {device.get('mac', '')}" if device.get("mac") else "",
				f"Производитель/тип: {device.get('vendor') or device.get('role', '')}" if device.get("vendor") or device.get("role") else "",
				f"Статус: {device.get('status', '')}" if device.get("status") else "",
			]
			self.selection_summary.set("  ·  ".join(value for value in details if value))
		self.draw()
		self.window.after_idle(self.scroll_to_selected_ip)

	def select_ip(self, ip):
		if ip in self.ip_values:
			self.selected_ip.set(ip)
			self.on_ip_selected()

	def scroll_to_selected_ip(self):
		bounds = self.node_bounds.get(self.focus_ip)
		if not bounds:
			return
		scroll_region = self.canvas.cget("scrollregion").split()
		if len(scroll_region) != 4:
			return
		scroll_height = max(float(scroll_region[3]), 1)
		visible_height = max(self.canvas.winfo_height(), 1)
		max_scroll = max(scroll_height - visible_height, 0)
		target_y = min(max(0, bounds[1] - 16), max_scroll)
		self.canvas.yview_moveto(target_y / scroll_height)

	def draw(self):
		canvas = self.canvas
		canvas.delete("all")
		width = max(canvas.winfo_width(), 1)
		height = max(canvas.winfo_height(), 1)
		margin = 24
		center_x = width / 2
		center_y = height / 2
		sphere_radius = max(70, min(width, height) * 0.34)
		content_width = max(width, 620)
		content_height = max(height, 480)

		canvas.create_text(margin, 10, text=self._tr(f"УСТРОЙСТВ: {len(self.devices)}"), anchor="nw",
						   fill=ACCENT, font=("Consolas", 9, "bold"))

		# Сетка меридианов и параллелей создаёт объёмный вид сферы.
		canvas.create_oval(
			center_x - sphere_radius, center_y - sphere_radius,
			center_x + sphere_radius, center_y + sphere_radius,
			fill="#0B0C15", outline=CYAN, width=2,
		)
		for latitude in (-45, 0, 45):
			lat_radius = sphere_radius * math.cos(math.radians(abs(latitude)))
			offset_y = -sphere_radius * math.sin(math.radians(latitude))
			canvas.create_oval(
				center_x - lat_radius, center_y - lat_radius + offset_y,
				center_x + lat_radius, center_y + lat_radius + offset_y,
				outline="#17323F", width=1,
			)
		for longitude in range(-60, 61, 30):
			rad = math.radians(longitude)
			x_scale = abs(math.cos(rad))
			canvas.create_oval(
				center_x - sphere_radius * x_scale, center_y - sphere_radius,
				center_x + sphere_radius * x_scale, center_y + sphere_radius,
				outline="#17323F", width=1,
			)

		gateway_selected = bool(self.gateway and self.focus_ip == self.gateway)
		gateway_radius = 42
		gateway_outline = ACCENT if gateway_selected else CYAN
		gateway_tag = ("gateway",)
		canvas.create_oval(
			center_x - gateway_radius, center_y - gateway_radius,
			center_x + gateway_radius, center_y + gateway_radius,
			fill="#102B33", outline=gateway_outline, width=4 if gateway_selected else 2,
			tags=gateway_tag,
		)
		canvas.create_text(center_x, center_y - 13, text=self._tr("ШЛЮЗ"), fill=ACCENT,
						   font=("Segoe UI Semibold", 10), tags=gateway_tag)
		canvas.create_text(center_x, center_y + 10, text=self.gateway or self._tr("не определён"),
						   fill=FG, font=("Consolas", 9, "bold"), tags=gateway_tag)
		if self.gateway:
			canvas.tag_bind("gateway", "<Button-1>", lambda _event, ip=self.gateway: self.select_ip(ip))

		positions = spherical_positions(len(self.devices), width, height)
		rendered = sorted(
			((position["z"], index, position) for index, position in enumerate(positions)),
			key=lambda item: item[0],
		)
		self.node_bounds = {}
		for z_value, index, position in rendered:
			device = self.devices[index]
			ip = str(device.get("ip", "") or "").strip()
			name = str(
				device.get("hostname")
				or device.get("netbios_name")
				or device.get("device")
				or self._tr("Устройство")
			)
			role = str(device.get("role") or device.get("category") or "")
			if len(name) > 20:
				name = name[:17] + "..."
			if len(role) > 24:
				role = role[:21] + "..."
			ip_label = ip or self._tr("IP не определён")
			x, y = position["center"]
			selected = bool(ip and ip == self.focus_ip)
			depth_scale = position["scale"]
			node_radius = max(18, int(27 * depth_scale))
			outline = ACCENT if selected else NODE_COLORS[index % len(NODE_COLORS)]
			canvas.create_line(center_x, center_y, x, y,
							   fill=CYAN if z_value >= 0 else "#17323F",
							   width=2 if z_value >= 0 else 1,
							   dash=(3, 3) if z_value < 0 else ())
			tag = f"device_{index}"
			canvas.create_oval(
				x - node_radius, y - node_radius,
				x + node_radius, y + node_radius,
				fill="#1A1D2B" if selected else PANEL,
				outline=outline, width=4 if selected else 2,
				tags=(tag,),
			)
			canvas.create_text(x, y - 2, text=str(index + 1), fill=outline,
							   font=("Segoe UI Semibold", 9, "bold"), tags=(tag,))
			label_tag = f"label_{index}"
			label_width = 150
			label_y = y + node_radius + 14
			canvas.create_rectangle(
				x - label_width / 2, label_y - 23,
				x + label_width / 2, label_y + 23,
				fill=PANEL, outline=outline,
				tags=(tag, label_tag),
			)
			canvas.create_text(x, label_y - 12, text=name, fill=FG,
							   font=("Segoe UI Semibold", 8), tags=(tag, label_tag))
			canvas.create_text(x, label_y, text=role or self._tr("Тип не определён"), fill=CYAN,
							   font=("Segoe UI", 7), tags=(tag, label_tag))
			canvas.create_text(x, label_y + 13, text=ip_label, fill=ACCENT if selected else MUTED,
							   font=("Consolas", 8), tags=(tag, label_tag))
			if ip:
				left = x - label_width / 2
				top = y - node_radius
				right = x + label_width / 2
				bottom = label_y + 23
				self.node_bounds.setdefault(ip, (left, top, right, bottom))
				canvas.tag_bind(tag, "<Button-1>", lambda _event, target=ip: self.select_ip(target))

		canvas.configure(scrollregion=(0, 0, content_width, content_height))


if __name__ == "__main__":
	root = tk.Tk()
	app = WifiViewer(root)
	root.mainloop()
