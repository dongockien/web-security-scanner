package websocket

import (
	"net/http"
	"sync"

	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"go.uber.org/zap"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		return true // Bỏ qua CORS
	},
}

type Hub struct {
	clients    map[*websocket.Conn]bool
	broadcast  chan []byte
	register   chan *websocket.Conn
	unregister chan *websocket.Conn
	mu         sync.Mutex
}

// KHÔI PHỤC ĐOẠN BỊ THIẾU: Khởi tạo biến GlobalHub
var GlobalHub = &Hub{
	broadcast:  make(chan []byte),
	register:   make(chan *websocket.Conn),
	unregister: make(chan *websocket.Conn),
	clients:    make(map[*websocket.Conn]bool),
}

func (h *Hub) Run() {
	for {
		select {
		case client := <-h.register:
			h.mu.Lock()
			h.clients[client] = true
			h.mu.Unlock() // FIX: Mở khóa đúng cách thay vì Lock 2 lần
			logger.Log.Info("WebSocket: Client mới đã kết nối")
		case client := <-h.unregister:
			h.mu.Lock()
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				client.Close()
				logger.Log.Info("WebSocket: Client đã ngắt kết nối")
			}
			h.mu.Unlock()
		case message := <-h.broadcast:
			h.mu.Lock()
			for client := range h.clients {
				err := client.WriteMessage(websocket.TextMessage, message)
				if err != nil {
					client.Close()
					delete(h.clients, client)
				}
			}
			h.mu.Unlock()
		}
	}
}

// TÌM HÀM ServeWS TRONG hub.go VÀ SỬA LẠI THÀNH THẾ NÀY:

func ServeWS(c *gin.Context) {
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		logger.Log.Error("WebSocket: Lỗi Upgrade kết nối", zap.Error(err))
		return
	}

	// Đăng ký client vào Hub
	GlobalHub.register <- conn

	// BẮT BUỘC: Giữ kết nối luôn mở bằng cách đọc tin nhắn (Dù client không gửi gì)
	// Vòng lặp này sẽ block lại, không cho hàm ServeWS kết thúc
	// Khi client đóng trình duyệt hoặc mất mạng, ReadMessage sẽ lỗi và vòng lặp thoát
	defer func() {
		GlobalHub.unregister <- conn
	}()

	for {
		_, _, err := conn.ReadMessage()
		if err != nil {
			// Lỗi đọc (ví dụ: client disconnect), thoát vòng lặp để dọn dẹp
			break
		}
	}
}

func (h *Hub) Broadcast(message []byte) {
	h.broadcast <- message
}
