# 🔌 SAST Scanner Plugin System

Система плагинов для расширения функциональности SAST Scanner. Позволяет разработчикам создавать собственные детекторы уязвимостей, правила безопасности, форматы экспорта и интеграции с внешними системами.

## 📋 Содержание

- [Архитектура системы](#архитектура-системы)
- [Типы плагинов](#типы-плагинов)
- [Создание плагинов](#создание-плагинов)
- [Примеры плагинов](#примеры-плагинов)
- [Конфигурация](#конфигурация)
- [API для плагинов](#api-для-плагинов)
- [Безопасность](#безопасность)

## 🏗️ Архитектура системы

```
┌─────────────────────────────────────────────────────────────┐
│                    SAST Scanner Core                        │
├─────────────────────────────────────────────────────────────┤
│  Plugin Manager  │  Plugin Registry  │  Plugin Loader      │
├─────────────────────────────────────────────────────────────┤
│              Plugin Interface (Base Classes)                │
├─────────────────────────────────────────────────────────────┤
│  Vulnerability   │  Custom Rules    │  Export Plugins      │
│  Detector        │  Plugin          │  Plugin              │
│  Plugins         │                  │                      │
├─────────────────────────────────────────────────────────────┤
│              External Plugin Files (.py)                   │
└─────────────────────────────────────────────────────────────┘
```

### Компоненты системы:

- **Plugin Manager** - управляет жизненным циклом плагинов
- **Plugin Registry** - реестр всех доступных плагинов
- **Plugin Loader** - загружает плагины из файлов и директорий
- **Plugin Interfaces** - базовые интерфейсы для разных типов плагинов

## 🎯 Типы плагинов

### 1. Vulnerability Detector Plugins
Детекторы уязвимостей для поиска специфических типов уязвимостей в коде.

**Интерфейс:** `VulnerabilityDetectorPlugin`

**Методы:**
- `detect_vulnerabilities(file_path, file_content, language)` - обнаружение уязвимостей
- `get_supported_languages()` - поддерживаемые языки
- `get_vulnerability_types()` - типы уязвимостей

### 2. Custom Rules Plugins
Пользовательские правила безопасности для расширения стандартного набора правил.

**Интерфейс:** `CustomRulesPlugin`

**Методы:**
- `get_rules()` - получение правил
- `validate_rule(rule)` - валидация правил

### 3. Export Plugins
Экспорт результатов сканирования в различные форматы.

**Интерфейс:** `ExportPlugin`

**Методы:**
- `export_results(scan_results, output_path, options)` - экспорт результатов
- `get_supported_formats()` - поддерживаемые форматы
- `get_file_extension(format_name)` - расширение файла

### 4. Notification Plugins
Отправка уведомлений о результатах сканирования.

**Интерфейс:** `NotificationPlugin`

**Методы:**
- `send_notification(message, recipients, options)` - отправка уведомлений
- `get_supported_channels()` - поддерживаемые каналы
- `test_connection()` - тест соединения

### 5. Integration Plugins
Интеграция с внешними системами и сервисами.

**Интерфейс:** `IntegrationPlugin`

**Методы:**
- `connect(config)` - подключение к системе
- `disconnect()` - отключение
- `sync_data(data)` - синхронизация данных

## 🛠️ Создание плагинов

### Базовый шаблон плагина:

```python
from sast_yaml_rules.core.plugins.base import BasePlugin, PluginMetadata, PluginType
from sast_yaml_rules.core.plugins.interfaces import VulnerabilityDetectorPlugin

class MyCustomPlugin(VulnerabilityDetectorPlugin):
    def __init__(self):
        super().__init__()
        # Инициализация плагина
    
    def get_metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="my_custom_plugin",
            version="1.0.0",
            description="Описание плагина",
            author="Ваше имя",
            plugin_type=PluginType.VULNERABILITY_DETECTOR,
            dependencies=[],
            config_schema={
                "type": "object",
                "properties": {
                    "option1": {"type": "string", "default": "value1"},
                    "option2": {"type": "boolean", "default": True}
                },
                "required": []
            }
        )
    
    def initialize(self, config: Dict[str, Any] = None) -> bool:
        self.config = config or {}
        # Инициализация с конфигурацией
        return True
    
    def cleanup(self) -> None:
        # Очистка ресурсов
        pass
    
    def detect_vulnerabilities(self, file_path: str, file_content: str, language: str) -> List[Dict[str, Any]]:
        # Логика обнаружения уязвимостей
        return []
    
    def get_supported_languages(self) -> List[str]:
        return ['python', 'javascript', 'java']
    
    def get_vulnerability_types(self) -> List[str]:
        return ['custom_vulnerability']
```

### Обязательные методы:

1. **`get_metadata()`** - возвращает метаданные плагина
2. **`initialize(config)`** - инициализация с конфигурацией
3. **`cleanup()`** - очистка ресурсов
4. **Специфичные методы интерфейса** - в зависимости от типа плагина

## 📚 Примеры плагинов

### 1. SQL Injection Detector
```python
# plugins/examples/sql_injection_detector.py
class SQLInjectionDetectorPlugin(VulnerabilityDetectorPlugin):
    # Детектирует SQL инъекции в коде
    # Поддерживает Python, JavaScript, Java, C#, PHP
    # Использует регулярные выражения для поиска паттернов
```

### 2. Custom Security Rules
```python
# plugins/examples/custom_security_rules.py
class CustomSecurityRulesPlugin(CustomRulesPlugin):
    # Предоставляет дополнительные правила безопасности
    # Обнаруживает хардкодные пароли, API ключи, токены
    # Проверяет использование устаревших функций
```

### 3. XML Export
```python
# plugins/examples/xml_export.py
class XMLExportPlugin(ExportPlugin):
    # Экспортирует результаты в XML формат
    # Поддерживает структурированный вывод
    # Включает метаданные и статистику
```

### 4. Webhook Notification
```python
# plugins/examples/webhook_notification.py
class WebhookNotificationPlugin(NotificationPlugin):
    # Отправляет уведомления через HTTP webhook
    # Поддерживает Slack, Discord, другие системы
    # Включает повторные попытки при ошибках
```

### 5. JIRA Integration
```python
# plugins/examples/jira_integration.py
class JiraIntegrationPlugin(IntegrationPlugin):
    # Интегрируется с JIRA для создания задач
    # Автоматически создает issues для уязвимостей
    # Поддерживает маппинг приоритетов
```

## ⚙️ Конфигурация

### Файл конфигурации: `plugins/plugin_config.py`

```python
PLUGIN_CONFIG = {
    "plugin_directories": [
        "plugins/examples",
        "plugins/custom",
        "plugins/third_party"
    ],
    
    "default_plugins": {
        "vulnerability_detectors": ["sql_injection_detector"],
        "custom_rules": ["custom_security_rules"],
        "export_plugins": ["xml_export"],
        "notification_plugins": [],
        "integration_plugins": []
    },
    
    "plugin_configurations": {
        "sql_injection_detector": {
            "severity_threshold": "HIGH",
            "enable_pattern_matching": True
        }
    }
}
```

### Настройка плагинов:

1. **Директории плагинов** - где искать плагины
2. **Плагины по умолчанию** - какие плагины загружать автоматически
3. **Конфигурации плагинов** - настройки для каждого плагина
4. **Безопасность** - ограничения для плагинов

## 🔌 API для плагинов

### Plugin Manager API:

```python
from sast_yaml_rules.core.plugins import PluginManager

# Создание менеджера
manager = PluginManager()

# Добавление директории плагинов
manager.add_plugin_directory("plugins/custom")

# Загрузка плагина
manager.load_plugin("my_plugin", config={"option": "value"})

# Получение активных плагинов
detectors = manager.get_vulnerability_detectors()
exporters = manager.get_export_plugins()

# Обнаружение уязвимостей
vulnerabilities = manager.detect_vulnerabilities(
    file_path="app.py",
    file_content=content,
    language="python"
)

# Экспорт результатов
manager.export_results(
    format_name="xml",
    scan_results=results,
    output_path="report.xml"
)
```

### Plugin Registry API:

```python
from sast_yaml_rules.core.plugins import PluginRegistry

# Создание реестра
registry = PluginRegistry()

# Регистрация плагина
registry.register_plugin(MyPlugin, metadata)

# Получение информации о плагинах
all_plugins = registry.get_all_plugins()
detectors = registry.get_vulnerability_detectors()
plugin_info = registry.get_plugin_info("my_plugin")

# Проверка зависимостей
is_valid = registry.validate_dependencies("my_plugin")
```

## 🔒 Безопасность

### Ограничения безопасности:

1. **Sandbox Mode** - изоляция выполнения плагинов
2. **Разрешенные импорты** - только безопасные модули
3. **Запрещенные функции** - блокировка опасных операций
4. **Валидация конфигурации** - проверка настроек плагинов

### Рекомендации:

- Используйте только проверенные плагины
- Регулярно обновляйте плагины
- Проверяйте конфигурации перед загрузкой
- Мониторьте активность плагинов

## 🚀 Использование

### 1. Создание плагина:

```bash
# Создать файл плагина
touch plugins/custom/my_plugin.py

# Добавить код плагина
# ...

# Обновить конфигурацию
# ...
```

### 2. Загрузка плагина:

```python
# В коде приложения
from sast_yaml_rules.core.plugins import PluginManager

manager = PluginManager()
manager.add_plugin_directory("plugins/custom")
manager.load_plugin("my_plugin")
```

### 3. Использование плагина:

```python
# Обнаружение уязвимостей
vulnerabilities = manager.detect_vulnerabilities(
    file_path="app.py",
    file_content=content,
    language="python"
)

# Экспорт результатов
manager.export_results(
    format_name="xml",
    scan_results=results,
    output_path="report.xml"
)
```

## 📖 Дополнительные ресурсы

- [Примеры плагинов](plugins/examples/)
- [API документация](docs/plugin-api.md)
- [Руководство по безопасности](docs/plugin-security.md)
- [Часто задаваемые вопросы](docs/plugin-faq.md)

## 🤝 Вклад в развитие

1. Создайте форк проекта
2. Создайте ветку для новой функции
3. Добавьте ваш плагин
4. Создайте Pull Request

## 📄 Лицензия

Плагины распространяются под той же лицензией, что и основной проект SAST Scanner.
