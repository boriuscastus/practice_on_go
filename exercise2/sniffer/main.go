package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type Config struct {
	Interface    string // сетевой интерфейс (например, "enp0s3")
	FilterIP     string // фильтр по IP
	AnalyzerAddr string
}

type PacketInfo struct {
	SrcIP    string `json:"src_ip"`
	DstIP    string `json:"dst_ip"`
	Protocol string `json:"protocol"`
	SrcPort  uint16 `json:"src_port"`
	DstPort  uint16 `json:"dst_port"`
	Size     int    `json:"size"`
}

type PacketSniffer struct {
	config  Config
	handle  *pcap.Handle
	udpConn *net.UDPConn // соединение с анализатором
}

func NewPacketSniffer(config Config) (*PacketSniffer, error) {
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

	analyzerAddr, err := net.ResolveUDPAddr("udp", config.AnalyzerAddr)
	if err != nil {
		handle.Close()
		return nil, fmt.Errorf("ошибка разрешения адреса анализатора: %v", err)
	}

	udpConn, err := net.DialUDP("udp", nil, analyzerAddr)
	if err != nil {
		handle.Close()
		return nil, fmt.Errorf("ошибка подключения к анализатору: %v", err)
	}

	return &PacketSniffer{
		config:  config,
		handle:  handle,
		udpConn: udpConn,
	}, nil
}

func (ps *PacketSniffer) processPacket(pkt gopacket.Packet) {
	// Извлекаем IP-слой
	ipLayer := pkt.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		return // Не IPv4 пакет, пропускаем
	}

	ip, _ := ipLayer.(*layers.IPv4)

	// ВРЕМЕННО: выводим каждый пакет для отладки
	fmt.Printf("Поймал пакет: %s -> %s, размер: %d\n",
		ip.SrcIP, ip.DstIP, len(pkt.Data()))

	// Создаем данные для отправки
	data := PacketInfo{
		SrcIP: ip.SrcIP.String(),
		DstIP: ip.DstIP.String(),
		Size:  len(pkt.Data()),
	}

	// Определяем протокол
	switch ip.Protocol {
	case layers.IPProtocolTCP:
		data.Protocol = "TCP"
		// Извлекаем TCP-порты
		if tcpLayer := pkt.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			tcp, _ := tcpLayer.(*layers.TCP)
			data.SrcPort = uint16(tcp.SrcPort)
			data.DstPort = uint16(tcp.DstPort)
		}
	case layers.IPProtocolUDP:
		data.Protocol = "UDP"
		if udpLayer := pkt.Layer(layers.LayerTypeUDP); udpLayer != nil {
			udp, _ := udpLayer.(*layers.UDP)
			data.SrcPort = uint16(udp.SrcPort)
			data.DstPort = uint16(udp.DstPort)
		}
	default:
		data.Protocol = ip.Protocol.String()
	}

	// Отправляем данные анализатору
	jsonData, _ := json.Marshal(data)
	n, err := ps.udpConn.Write(jsonData)
	if err != nil {
		fmt.Printf("Ошибка отправки данных анализатору: %v\n", err)
	} else {
		fmt.Printf("Отправлено %d байт анализатору\n", n)
	}
}

func (ps *PacketSniffer) Start() {
	// Канал для сигналов остановки
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Канал для пакетов от pcap
	packetSource := gopacket.NewPacketSource(ps.handle, ps.handle.LinkType())
	packetChan := packetSource.Packets()

	fmt.Printf("Начинаем захват пакетов на интерфейсе %s\n", ps.config.Interface)
	fmt.Printf("Фильтр по IP: %s\n", ps.config.FilterIP)
	fmt.Printf("Отправка данных на: %s\n", ps.config.AnalyzerAddr)
	fmt.Println("Нажмите Ctrl+C для остановки")

	for {
		select {
		case packet := <-packetChan:
			// Получили новый пакет
			ps.processPacket(packet)

		case <-sigChan:
			// Получили сигнал остановки
			fmt.Println("\nОстанавливаем sniffer...")
			ps.udpConn.Close()
			ps.handle.Close()
			return
		}
	}
}

func main() {
	if len(os.Args) < 4 {
		fmt.Println("Использование: ./sniffer <интерфейс> <IP-фильтр> <адрес_анализатора>")
		fmt.Println("Пример: ./sniffer enp0s3 192.168.1.100 127.0.0.1:8888")
		os.Exit(1)
	}

	config := Config{
		Interface:    os.Args[1],
		FilterIP:     os.Args[2],
		AnalyzerAddr: os.Args[3],
	}

	sniffer, err := NewPacketSniffer(config)
	if err != nil {
		fmt.Printf("Ошибка: %v\n", err)
		os.Exit(1)
	}
	defer sniffer.handle.Close()
	defer sniffer.udpConn.Close()

	sniffer.Start()
}
