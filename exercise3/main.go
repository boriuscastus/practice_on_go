package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"sort"
)

// Структура для хранения слова и его частоты
type WordFreq struct {
	Word  []byte
	Count int
}

func main() {
	// Проверяем аргументы командной строки
	if len(os.Args) != 2 {
		fmt.Println("Использование: ./wordcount <файл>")
		os.Exit(1)
	}

	filename := os.Args[1]

	// Открываем файл
	file, err := os.Open(filename)
	if err != nil {
		fmt.Printf("Ошибка открытия файла: %v\n", err)
		os.Exit(1)
	}
	defer file.Close()

	// Чтение файла с буфером (эффективно для больших файлов)
	scanner := bufio.NewScanner(file)

	// Устанавливаем максимальный размер буфера для больших слов
	// (на случай бинарных файлов)
	maxBufferSize := 1024 * 1024 // 1MB
	buffer := make([]byte, maxBufferSize)
	scanner.Buffer(buffer, maxBufferSize)

	// Разделяем на слова по любой не-букве
	scanner.Split(scanWords)

	// используем slice для хранения пар вместо map
	words := make([]WordFreq, 0)

	// Читаем все слова
	for scanner.Scan() {
		word := scanner.Bytes()

		// Приводим к нижнему регистру прямо в байтах
		word = toLower(word)

		// Ищем слово в нашем срезе
		found := false
		for i := range words {
			if bytes.Equal(words[i].Word, word) {
				words[i].Count++
				found = true
				break
			}
		}

		// Если не нашли - добавляем новое
		if !found && len(word) > 0 {
			// Копируем слово, потому что scanner.Bytes() переиспользует буфер
			wordCopy := make([]byte, len(word))
			copy(wordCopy, word)
			words = append(words, WordFreq{Word: wordCopy, Count: 1})
		}
	}

	if err := scanner.Err(); err != nil {
		fmt.Printf("Ошибка чтения файла: %v\n", err)
		os.Exit(1)
	}

	// Сортируем по убыванию частоты
	sort.Slice(words, func(i, j int) bool {
		return words[i].Count > words[j].Count
	})

	// Выводим топ-20
	for i := 0; i < 20 && i < len(words); i++ {
		fmt.Printf("%d %s\n", words[i].Count, words[i].Word)
	}
}

// scanWords - своя функция разделения на слова (аналог tr -cs 'a-zA-Z' '[\n*]')
func scanWords(data []byte, atEOF bool) (advance int, token []byte, err error) {
	// Пропускаем не-буквы
	start := 0
	for start < len(data) && !isLetter(data[start]) {
		start++
	}

	// Ищем конец слова (до следующей не-буквы)
	for i := start; i < len(data); i++ {
		if !isLetter(data[i]) {
			return i + 1, data[start:i], nil
		}
	}

	// Если достигнут конец файла
	if atEOF && len(data) > start {
		return len(data), data[start:], nil
	}

	// Запрашиваем больше данных
	return start, nil, nil
}

// isLetter проверяет, является ли байт буквой (a-z, A-Z)
func isLetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// toLower приводит байты к нижнему регистру на месте
func toLower(word []byte) []byte {
	for i := 0; i < len(word); i++ {
		if word[i] >= 'A' && word[i] <= 'Z' {
			word[i] = word[i] + ('a' - 'A')
		}
	}
	return word
}
