package main

import (
	"fmt"
	"log"
	"math"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// Конфигурация программы (можно задавать через аргументы командной строки)
type Config struct {
	Interface  string        // сетевой интерфейс (например, "eth0")
	FilterIP   string        // фильтр по IP
	WindowSize int           // размер скользящего окна (в пакетах)
	Period     time.Duration // периодичность вывода
	Feature    string        // по чему считать энтропию ("port", "size", "protocol")
}

// PacketInfo - информация о пакете, которую мы храним
type PacketInfo struct {
	SrcIP     string
	DstIP     string
	Protocol  string
	SrcPort   uint16
	DstPort   uint16
	Size      int
	Timestamp time.Time
}

// EntropyCalculator - структура для расчета энтропии
type EntropyCalculator struct {
	window     []PacketInfo   // скользящее окно пакетов
	windowSize int            // максимальный размер окна
	feature    string         // по какой характеристике считаем
	counts     map[string]int // счетчики для каждого значения
}

func NewEntropyCalculator(windowSize int, feature string) *EntropyCalculator {
	return &EntropyCalculator{
		window:     make([]PacketInfo, 0, windowSize),
		windowSize: windowSize,
		feature:    feature,
		counts:     make(map[string]int),
	}
}

// AddPacket добавляет пакет в окно и обновляет счетчики
func (ec *EntropyCalculator) AddPacket(pkt PacketInfo) {
	// Если окно уже заполнено, удаляем самый старый пакет
	if len(ec.window) == ec.windowSize {
		oldest := ec.window[0]
		ec.decrementCount(oldest)
		ec.window = ec.window[1:]
	}

	// Добавляем новый пакет
	ec.window = append(ec.window, pkt)
	ec.incrementCount(pkt)
}

// incrementCount увеличивает счетчик для значения из пакета
func (ec *EntropyCalculator) incrementCount(pkt PacketInfo) {
	key := ec.getFeatureKey(pkt)
	ec.counts[key]++
}

// decrementCount уменьшает счетчик (при удалении старого пакета)
func (ec *EntropyCalculator) decrementCount(pkt PacketInfo) {
	key := ec.getFeatureKey(pkt)
	ec.counts[key]--
	if ec.counts[key] == 0 {
		delete(ec.counts, key) // удаляем ключ, если счетчик стал 0
	}
}

// getFeatureKey извлекает характеристику из пакета для подсчета
func (ec *EntropyCalculator) getFeatureKey(pkt PacketInfo) string {
	switch ec.feature {
	case "port":
		// Энтропия по портам (комбинация src+dest порт)
		return fmt.Sprintf("%d-%d", pkt.SrcPort, pkt.DstPort)
	case "size":
		// Энтропия по размеру (группируем по диапазонам)
		// Разбиваем на диапазоны: 0-64, 65-128, 129-256, 257-512, 513-1024, 1025-1500
		switch {
		case pkt.Size <= 64:
			return "tiny"
		case pkt.Size <= 128:
			return "small"
		case pkt.Size <= 256:
			return "medium"
		case pkt.Size <= 512:
			return "large"
		case pkt.Size <= 1024:
			return "xlarge"
		default:
			return "huge"
		}
	case "protocol":
		return pkt.Protocol
	default:
		return "unknown"
	}
}

// CalculateEntropy вычисляет энтропию Шеннона для текущего окна
func (ec *EntropyCalculator) CalculateEntropy() float64 {
	if len(ec.window) == 0 {
		return 0.0
	}

	total := float64(len(ec.window))
	entropy := 0.0

	for _, count := range ec.counts {
		if count == 0 {
			continue
		}
		p := float64(count) / total
		entropy -= p * math.Log2(p)
	}

	return entropy
}

// PacketAnalyzer - основной объект для захвата пакетов
type PacketAnalyzer struct {
	config     Config
	calculator *EntropyCalculator
	handle     *pcap.Handle
}

func NewPacketAnalyzer(config Config) (*PacketAnalyzer, error) {
	// Открываем устройство для захвата
	handle, err := pcap.OpenLive(config.Interface, 1600, true, pcap.BlockForever)
	if err != nil {
		return nil, fmt.Errorf("ошибка открытия интерфейса: %v", err)
	}

	// Устанавливаем фильтр BPF (Berkeley Packet Filter)
	// Это эффективный фильтр на уровне ядра
	if config.FilterIP != "" {
		filter := fmt.Sprintf("host %s", config.FilterIP)
		err = handle.SetBPFFilter(filter)
		if err != nil {
			handle.Close()
			return nil, fmt.Errorf("ошибка установки фильтра: %v", err)
		}
		fmt.Printf("Установлен фильтр: %s\n", filter)
	}

	return &PacketAnalyzer{
		config:     config,
		calculator: NewEntropyCalculator(config.WindowSize, config.Feature),
		handle:     handle,
	}, nil
}

// processPacket обрабатывает один пакет
func (ps *PacketAnalyzer) processPacket(pkt gopacket.Packet) {
	// Извлекаем IP-слой
	ipLayer := pkt.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		return // Не IPv4 пакет, пропускаем
	}

	ip, _ := ipLayer.(*layers.IPv4)

	// Создаем структуру PacketInfo
	info := PacketInfo{
		SrcIP:     ip.SrcIP.String(),
		DstIP:     ip.DstIP.String(),
		Timestamp: pkt.Metadata().Timestamp,
		Size:      len(pkt.Data()),
	}

	// Определяем протокол
	switch ip.Protocol {
	case layers.IPProtocolTCP:
		info.Protocol = "TCP"
		// Извлекаем TCP-порты
		if tcpLayer := pkt.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			tcp, _ := tcpLayer.(*layers.TCP)
			info.SrcPort = uint16(tcp.SrcPort)
			info.DstPort = uint16(tcp.DstPort)
		}
	case layers.IPProtocolUDP:
		info.Protocol = "UDP"
		if udpLayer := pkt.Layer(layers.LayerTypeUDP); udpLayer != nil {
			udp, _ := udpLayer.(*layers.UDP)
			info.SrcPort = uint16(udp.SrcPort)
			info.DstPort = uint16(udp.DstPort)
		}
	default:
		info.Protocol = ip.Protocol.String()
	}

	// Добавляем пакет в калькулятор
	ps.calculator.AddPacket(info)
}

// Start запускает сниффинг пакетов
func (ps *PacketAnalyzer) Start() {
	// Канал для периодического вывода энтропии
	ticker := time.NewTicker(ps.config.Period)
	defer ticker.Stop()

	// Канал для сигналов остановки
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Канал для пакетов от pcap
	packetSource := gopacket.NewPacketSource(ps.handle, ps.handle.LinkType())
	packetChan := packetSource.Packets()

	fmt.Printf("Начинаем захват пакетов на интерфейсе %s\n", ps.config.Interface)
	fmt.Printf("Фильтр по IP: %s\n", ps.config.FilterIP)
	fmt.Printf("Размер окна: %d пакетов\n", ps.config.WindowSize)
	fmt.Printf("Характеристика: %s\n", ps.config.Feature)
	fmt.Printf("Периодичность вывода: %v\n", ps.config.Period)
	fmt.Println("Нажмите Ctrl+C для остановки")
	fmt.Println(strings.Repeat("-", 50))

	for {
		select {
		case packet := <-packetChan:
			// Получили новый пакет
			ps.processPacket(packet)

		case <-ticker.C:
			// Время вывести энтропию
			entropy := ps.calculator.CalculateEntropy()
			packetCount := len(ps.calculator.window)
			fmt.Printf("[%s] Пакетов в окне: %d, Энтропия: %.4f\n",
				time.Now().Format("15:04:05"), packetCount, entropy)

		case <-sigChan:
			// Получили сигнал остановки
			fmt.Println("\nОстанавливаем программу...")
			return
		}
	}
}

// Close закрывает ресурсы
func (ps *PacketAnalyzer) Close() {
	ps.handle.Close()
}

func main() {
	// Разбор аргументов командной строки
	if len(os.Args) < 6 {
		fmt.Println("Использование: ./analyzer <интерфейс> <IP-фильтр> <размер_окна> <период_сек> <характеристика>")
		fmt.Println("Пример: ./analyzer eth0 192.168.1.100 100 5 port")
		fmt.Println("Характеристики: port, size, protocol")
		os.Exit(1)
	}

	// Парсим аргументы
	iface := os.Args[1]
	filterIP := os.Args[2]
	windowSize, err := strconv.Atoi(os.Args[3])
	if err != nil {
		log.Fatal("Ошибка размера окна:", err)
	}
	periodSec, err := strconv.Atoi(os.Args[4])
	if err != nil {
		log.Fatal("Ошибка периода:", err)
	}
	feature := os.Args[5]

	// Создаем конфигурацию
	config := Config{
		Interface:  iface,
		FilterIP:   filterIP,
		WindowSize: windowSize,
		Period:     time.Duration(periodSec) * time.Second,
		Feature:    feature,
	}

	// Создаем сниффер
	analyzer, err := NewPacketAnalyzer(config)
	if err != nil {
		log.Fatal("Ошибка создания сниффера:", err)
	}
	defer analyzer.Close()

	// Запускаем
	analyzer.Start()
}
