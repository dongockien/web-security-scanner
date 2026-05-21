package websocket

import (
	"net/http"
	"time"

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

type Client struct {
	hub  *Hub
	conn *websocket.Conn
	send chan []byte
}

const (
	// Thời gian cho phép ghi tin nhắn vào mạng
	writeWait = 10 * time.Second

	// Thời gian cho phép chờ Pong từ client (Heartbeat)
	pongWait = 60 * time.Second

	// Tần suất gửi Ping tới client (Phải nhỏ hơn pongWait)
	pingPeriod = (pongWait * 9) / 10
)

// writePump chuyên nhiệm vụ đẩy dữ liệu vào mạng (Non-blocking)
func (c *Client) writePump() {
	ticker := time.NewTicker(pingPeriod)
	defer func() {
		ticker.Stop()
		c.conn.Close()
	}()
	for {
		select {
		case message, ok := <-c.send:
			c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if !ok {
				// The hub closed the channel.
				c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}

			w, err := c.conn.NextWriter(websocket.TextMessage)
			if err != nil {
				return
			}
			w.Write(message)

			// Thêm các tin nhắn đang xếp hàng vào cùng 1 gói TCP (nếu có)
			n := len(c.send)
			for i := 0; i < n; i++ {
				w.Write(<-c.send)
			}

			if err := w.Close(); err != nil {
				return
			}

		case <-ticker.C:
			c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// readPump giữ kết nối sống và bắt sự kiện ngắt kết nối
func (c *Client) readPump() {
	defer func() {
		c.hub.unregister <- c
		c.conn.Close()
	}()
	
	// Cấu hình giới hạn đọc và cơ chế Pong
	c.conn.SetReadLimit(512 * 1024) // 512KB max message size
	c.conn.SetReadDeadline(time.Now().Add(pongWait))
	c.conn.SetPongHandler(func(string) error { 
		c.conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil 
	})

	for {
		_, _, err := c.conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				logger.Log.Error("WebSocket: Lỗi kết nối bất thường", zap.Error(err))
			}
			break
		}
	}
}

type Hub struct {
	clients    map[*Client]bool
	broadcast  chan []byte
	register   chan *Client
	unregister chan *Client
	l          *zap.Logger
}

var GlobalHub = &Hub{
	broadcast:  make(chan []byte, 4096),
	register:   make(chan *Client),
	unregister: make(chan *Client),
	clients:    make(map[*Client]bool),
}

func (h *Hub) Run() {
	if h.l == nil {
		h.l = logger.Named("websocket")
	}

	// [BẢN VÁ ENTERPRISE]: Cơ chế Batching gom tin nhắn mỗi 100ms để tránh "Spam F5" khi chạy nhiều Worker
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	var messageBuffer [][]byte

	for {
		select {
		case client := <-h.register:
			h.clients[client] = true
			h.l.Info("WebSocket: Client mới đã kết nối (Batching mode enabled)")

		case client := <-h.unregister:
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				close(client.send)
				h.l.Info("WebSocket: Client đã ngắt kết nối")
			}

		case message := <-h.broadcast:
			messageBuffer = append(messageBuffer, message)
			// Nếu buffer quá lớn (trên 500 tin nhắn), flush ngay lập tức để tránh delay quá lâu
			if len(messageBuffer) > 500 {
				h.flushBuffer(&messageBuffer)
			}

		case <-ticker.C:
			h.flushBuffer(&messageBuffer)
		}
	}
}

// flushBuffer đóng gói buffer thành JSON Array và gửi tới tất cả client
func (h *Hub) flushBuffer(buffer *[][]byte) {
	if len(*buffer) == 0 {
		return
	}

	// Đóng gói mảng: [msg1, msg2, ...]
	// Lưu ý: Các message đã là JSON bytes, ta chỉ cần bọc chúng lại
	var finalMessage []byte
	finalMessage = append(finalMessage, '[')
	for i, msg := range *buffer {
		finalMessage = append(finalMessage, msg...)
		if i < len(*buffer)-1 {
			finalMessage = append(finalMessage, ',')
		}
	}
	finalMessage = append(finalMessage, ']')

	// Gửi cho tất cả client
	for client := range h.clients {
		select {
		case client.send <- finalMessage:
		default:
			h.l.Warn("WebSocket: Client chậm, đang ngắt kết nối", zap.String("remote_addr", client.conn.RemoteAddr().String()))
			close(client.send)
			delete(h.clients, client)
		}
	}

	// Reset buffer
	*buffer = (*buffer)[:0]
}

func ServeWS(c *gin.Context) {
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		logger.Log.Error("WebSocket: Lỗi Upgrade kết nối", zap.Error(err))
		return
	}

	client := &Client{hub: GlobalHub, conn: conn, send: make(chan []byte, 1024)}
	client.hub.register <- client

	// Cực kỳ quan trọng: Mở riêng 1 luồng để chuyên đẩy message qua mạng (Non-blocking)
	go client.writePump()
	
	// Khóa luồng chính của HTTP Request này để giữ connection sống
	client.readPump()
}

func (h *Hub) Broadcast(message []byte) {
	h.broadcast <- message
}
