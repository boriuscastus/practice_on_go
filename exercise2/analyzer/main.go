package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// PacketInfo - та же структура, что и в сниффере
type PacketInfo struct {
	SrcIP    string `json:"src_ip"`
	DstIP    string `json:"dst_ip"`
	SrcPort  uint16 `json:"src_port"`
	DstPort  uint16 `json:"dst_port"`
	Protocol string `json:"protocol"`
	Size     int    `json:"size"`
}

// HostStats - статистика по хосту
type HostStats struct {
	IP          string
	PacketCount int64
	ByteCount   int64
}

// Analyzer - главная структура анализатора
type Analyzer struct {
	listenAddr string                // адрес для прослушивания (например, ":8888")
	stats      map[string]*HostStats // статистика по IP-адресам
	period     time.Duration         // периодичность вывода статистики
}

func NewAnalyzer(listenAddr string, period time.Duration) *Analyzer {
	return &Analyzer{
		listenAddr: listenAddr,
		stats:      make(map[string]*HostStats),
		period:     period,
	}
}

// updateStats обновляет статистику на основе полученного пакета
func (a *Analyzer) updateStats(data PacketInfo) {
	// Обновляем статистику для источника
	srcStats, exists := a.stats[data.SrcIP]
	if !exists {
		srcStats = &HostStats{IP: data.SrcIP}
		a.stats[data.SrcIP] = srcStats
	}
	srcStats.PacketCount++
	srcStats.ByteCount += int64(data.Size)

	// Обновляем статистику для назначения
	dstStats, exists := a.stats[data.DstIP]
	if !exists {
		dstStats = &HostStats{IP: data.DstIP}
		a.stats[data.DstIP] = dstStats
	}
	dstStats.PacketCount++
	dstStats.ByteCount += int64(data.Size)
}

// printTop выводит топ IP по пакетам и байтам
func (a *Analyzer) printTop() {
	if len(a.stats) == 0 {
		fmt.Println("Статистика пуста")
		return
	}

	// Преобразуем map в slice для сортировки
	statsSlice := make([]*HostStats, 0, len(a.stats))
	for _, stat := range a.stats {
		statsSlice = append(statsSlice, stat)
	}

	// Сортируем по количеству пакетов (убывание)
	sort.Slice(statsSlice, func(i, j int) bool {
		return statsSlice[i].PacketCount > statsSlice[j].PacketCount
	})

	fmt.Printf("\n=== ТОП IP ПО ПАКЕТАМ ===\n")
	for i, stat := range statsSlice {
		if i >= 5 { // показываем топ-5
			break
		}
		fmt.Printf("%d. %s: %d пакетов\n", i+1, stat.IP, stat.PacketCount)
	}

	// Сортируем по количеству байтов
	sort.Slice(statsSlice, func(i, j int) bool {
		return statsSlice[i].ByteCount > statsSlice[j].ByteCount
	})

	fmt.Printf("\n=== ТОП IP ПО БАЙТАМ ===\n")
	for i, stat := range statsSlice {
		if i >= 5 {
			break
		}
		// Переводим байты в человекочитаемый формат
		bytes := stat.ByteCount
		var unit string
		var value float64

		switch {
		case bytes < 1024:
			value = float64(bytes)
			unit = "Б"
		case bytes < 1024*1024:
			value = float64(bytes) / 1024
			unit = "КБ"
		case bytes < 1024*1024*1024:
			value = float64(bytes) / (1024 * 1024)
			unit = "МБ"
		default:
			value = float64(bytes) / (1024 * 1024 * 1024)
			unit = "ГБ"
		}

		fmt.Printf("%d. %s: %.2f %s\n", i+1, stat.IP, value, unit)
	}
	fmt.Println(strings.Repeat("-", 40))
}

func (a *Analyzer) Start() error {
	// Создаем UDP сервер
	addr, err := net.ResolveUDPAddr("udp", a.listenAddr)
	if err != nil {
		return fmt.Errorf("ошибка разрешения адреса: %v", err)
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("ошибка запуска UDP сервера: %v", err)
	}
	defer conn.Close()

	fmt.Printf("Анализатор запущен на %s\n", a.listenAddr)
	fmt.Printf("Периодичность вывода: %v\n", a.period)

	// Канал для сигналов остановки
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Таймер для периодического вывода статистики
	ticker := time.NewTicker(a.period)
	defer ticker.Stop()

	// Буфер для приема данных
	buffer := make([]byte, 65535)

	for {
		select {
		case <-ticker.C:
			a.printTop()

		case <-sigChan:
			fmt.Println("\nОстанавливаем анализатор...")
			a.printTop() // выводим финальную статистику
			return nil

		default:
			// Устанавливаем таймаут на чтение, чтобы не блокироваться навсегда
			conn.SetReadDeadline(time.Now().Add(1 * time.Second))
			n, _, err := conn.ReadFromUDP(buffer)

			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue // таймаут - просто идем дальше
				}
				fmt.Printf("Ошибка чтения: %v\n", err)
				continue
			}

			// Декодируем JSON
			var data PacketInfo
			err = json.Unmarshal(buffer[:n], &data)
			if err != nil {
				fmt.Printf("Ошибка декодирования: %v\n", err)
				continue
			}

			if err == nil {
				fmt.Printf("[DEBUG] Получен пакет: %+v\n", data)
			}

			// Обновляем статистику
			a.updateStats(data)
		}
	}
}

func main() {
	if len(os.Args) < 3 {
		fmt.Println("Использование: ./analyzer <порт> <период_сек>")
		fmt.Println("Пример: ./analyzer :8888 5")
		os.Exit(1)
	}

	listenAddr := os.Args[1]
	if listenAddr[0] != ':' {
		// Если порт без двоеточия, добавляем
		listenAddr = ":" + listenAddr
	}

	periodSec, err := strconv.Atoi(os.Args[2])
	if err != nil {
		fmt.Printf("Ошибка периода: %v\n", err)
		os.Exit(1)
	}

	analyzer := NewAnalyzer(listenAddr, time.Duration(periodSec)*time.Second)

	if err := analyzer.Start(); err != nil {
		fmt.Printf("Ошибка: %v\n", err)
		os.Exit(1)
	}
}
