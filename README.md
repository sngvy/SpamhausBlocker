# SpamhausBlocker

## Описание

Двусторонняя блокировка IPv4/IPv6-трафика с адресов и на адреса сетей Spamhaus DROP через ipset и UFW/iptables, включая транзитный трафик. Списки обновляются ежедневно в 03:30, правила защиты проверяются каждые 2 минуты.

Поддерживаемые системы: Debian/Ubuntu; root, systemd, Python 3, cron.

## Установка

```bash
sudo bash -c 's=$(curl -fsSL https://raw.githubusercontent.com/sngvy/SpamhausBlocker/main/SpamhausBlocker.sh) && [[ -n $s ]] && bash <(printf "%s\n" "$s")'
```

## Настройка

- **Файрвол:** UFW или iptables (FILTER).
- **Область блокировки:** всегда `INPUT`, `OUTPUT` и `FORWARD` (оба направления).
- **Обновление при загрузке:** включить или отключить при первой установке.

## Удаление

```bash
sudo bash -c 's=$(curl -fsSL https://raw.githubusercontent.com/sngvy/SpamhausBlocker/main/SpamhausBlocker.sh) && [[ -n $s ]] && bash <(printf "%s\n" "$s") --uninstall'
```

## Файлы и службы

| Путь | Назначение |
|---|---|
| `/etc/spamhausblocker/` | Конфигурация и списки адресов |
| `/etc/spamhausblocker/backup/` | Временные резервные копии для отката при ошибках |
| `/usr/local/bin/update-spamhausblocker.sh` | Обновление списков и управление правилами |
| `/var/log/spamhausblocker_update.log` | Журнал обновлений |
| `/etc/logrotate.d/spamhausblocker` | Ротация журнала |

| Служба | Назначение |
|---|---|
| `spamhausblocker-ipset.service` | Восстановление ipset при загрузке |
| `spamhausblocker-rules.service` | Проверка и восстановление правил |
| `spamhausblocker-update.service` | Обновление списка при загрузке (опционально) |
| `cron` | Ежедневное обновление и проверка правил каждые 2 минуты |

## Диагностика

```bash
# Состояние служб
systemctl status spamhausblocker-ipset.service spamhausblocker-rules.service

# Расписание обслуживания
sudo crontab -l

# Журнал обновлений
sudo tail -n 50 /var/log/spamhausblocker_update.log
```

Ручное обслуживание:

```bash
# Обновление списков
sudo /usr/local/bin/update-spamhausblocker.sh update

# Проверка и восстановление правил
sudo /usr/local/bin/update-spamhausblocker.sh ensure-rules
```
