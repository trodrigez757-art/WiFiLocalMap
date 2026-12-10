# Wi-Fi Local Map

Локальное настольное приложение для просмотра Wi-Fi и сетевых интерфейсов, обнаружения устройств в своей локальной сети и базового мониторинга. Интерфейс поддерживает русский и английский языки.

Wi-Fi Local Map is a desktop application for inspecting Wi-Fi and network interfaces, discovering devices on your own local network, and basic monitoring. The interface supports Russian and English.

## Возможности / Features

- Просмотр доступных Wi-Fi сетей и сетевых интерфейсов.
- Сканирование ограниченной локальной подсети и карта найденных устройств.
- Базовая оценка сетевых рисков и обнаружение устройств.
- Мониторинг пропускной способности и приём NetFlow v9.
- BLE-обнаружение и GATT-аудит на Windows.
- Встроенная панель команд, экспорт и импорт данных.

- View nearby Wi-Fi networks and network interfaces.
- Scan a bounded local subnet and visualize discovered devices.
- Basic network risk indicators and device discovery.
- Bandwidth monitoring and NetFlow v9 collection.
- BLE discovery and GATT audit on Windows.
- Built-in command panel and data import/export.

> **Ограничения / Limitations:** приложение не перехватывает пакеты и не сохраняет PCAP/PCAPNG; декодирование протоколов, сборка потоков, извлечение файлов и расшифровка TLS не реализованы. Функции зависят от ОС и доступных системных утилит. Проверяйте только сети и устройства, на которые у вас есть разрешение.
>
> The application does not capture packets or write PCAP/PCAPNG files. Protocol dissection, stream reconstruction, file extraction, and TLS decryption are not implemented. Features depend on the operating system and available system utilities. Only inspect networks and devices you are authorized to manage.

## Запуск из исходников / Run from source

Требуется Python 3.10+ и Tkinter. Внешние Python-пакеты для запуска приложения не нужны.

Python 3.10+ and Tkinter are required. The application has no third-party runtime dependencies.

```powershell
python wifiresiver.py
```

Для просмотра доступных команд откройте встроенную панель команд и введите `help`.

Open the built-in command panel and enter `help` to see the available commands.

## Тесты / Tests

```powershell
python -m unittest discover -s tests -p "test_*.py"
```

## Сборка Windows-приложения / Build for Windows

```powershell
python -m pip install -r requirements-build.txt
python -m PyInstaller packaging\WiFiLocalMap.spec
```

Готовый файл появится в `dist\WiFiLocalMap.exe`. Чтобы собрать установщик, откройте `packaging\WiFiLocalMap.iss` в Inno Setup после сборки приложения.

The executable is written to `dist\WiFiLocalMap.exe`. To create an installer, open `packaging\WiFiLocalMap.iss` with Inno Setup after building the application.

## Структура / Layout

- `wifiresiver.py` — основной исходный файл приложения / application entry point.
- `tests/` — тесты стандартной библиотеки Python / Python standard-library tests.
- `packaging/` — конфигурация PyInstaller и Inno Setup / PyInstaller and Inno Setup configuration.

## Лицензия / License

Лицензия не приложена. Выберите и добавьте лицензию перед публикацией, если хотите разрешить другим использовать, изменять или распространять код.

No license is included. Choose and add a license before publishing if you want to grant others permission to use, modify, or distribute the code.
