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

// writePump chuyên nhiệm vụ đẩy dữ liệu vào mạng (Non-blocking)
func (c *Client) writePump() {
	defer func() {
		c.conn.Close()
	}()
	for {
		select {
		case message, ok := <-c.send:
			if !ok {
				// The hub closed the channel.
				c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}

			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			err := c.conn.WriteMessage(websocket.TextMessage, message)
			if err != nil {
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
	for {
		_, _, err := c.conn.ReadMessage()
		if err != nil {
			break
		}
	}
}

type Hub struct {
	clients    map[*Client]bool
	broadcast  chan []byte
	register   chan *Client
	unregister chan *Client
}

var GlobalHub = &Hub{
	broadcast:  make(chan []byte, 256), // Buffered broadcast chống dội
	register:   make(chan *Client),
	unregister: make(chan *Client),
	clients:    make(map[*Client]bool),
}

func (h *Hub) Run() {
	for {
		select {
		case client := <-h.register:
			h.clients[client] = true
			logger.Log.Info("WebSocket: Client mới đã kết nối (Channel-per-client model)")
		case client := <-h.unregister:
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				close(client.send)
				logger.Log.Info("WebSocket: Client đã ngắt kết nối")
			}
		case message := <-h.broadcast:
			for client := range h.clients {
				select {
				case client.send <- message:
				default:
					// NẾU client bị chậm (channel đầy) -> Kick ra ngay để bảo vệ Hub
					close(client.send)
					delete(h.clients, client)
				}
			}
		}
	}
}

func ServeWS(c *gin.Context) {
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		logger.Log.Error("WebSocket: Lỗi Upgrade kết nối", zap.Error(err))
		return
	}

	client := &Client{hub: GlobalHub, conn: conn, send: make(chan []byte, 256)}
	client.hub.register <- client

	// Cực kỳ quan trọng: Mở riêng 1 luồng để chuyên đẩy message qua mạng (Non-blocking)
	go client.writePump()
	
	// Khóa luồng chính của HTTP Request này để giữ connection sống
	client.readPump()
}

func (h *Hub) Broadcast(message []byte) {
	h.broadcast <- message
}
