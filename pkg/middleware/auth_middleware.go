package middleware

import (
	"net/http"
	"strings"

	"github.com/dongockien/web-security-scanner/pkg/auth"
	"github.com/gin-gonic/gin"
)

// JWTAuth là anh bảo vệ, chặn mọi request đi vào các API nhạy cảm
func JWTAuth(secret string) gin.HandlerFunc {
	return func(c *gin.Context) {
		// 1. Yêu cầu khách xuất trình thẻ (Lấy header Authorization)
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Truy cập bị từ chối: Thiếu token xác thực"})
			return
		}

		// 2. Kiểm tra format thẻ xem có đúng chuẩn "Bearer <token>" không
		parts := strings.Split(authHeader, " ")
		if len(parts) != 2 || parts[0] != "Bearer" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Định dạng token không hợp lệ (Cần có chữ Bearer ở đầu)"})
			return
		}

		tokenString := parts[1]

		// 3. Mang thẻ đi soi chiếu (Xác thực chữ ký JWT)
		claims, err := auth.ValidateToken(tokenString, secret)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Token đã hết hạn hoặc bị giả mạo"})
			return
		}

		// 4. Nếu thẻ xịn, lưu tên khách vào bộ nhớ tạm (Context) để lỡ bên trong API cần dùng thì lấy ra
		c.Set("user_id", claims.UserID)
		c.Set("username", claims.Username)
		c.Set("role", claims.Role)

		// 5. Mở cửa cho khách đi tiếp vào bên trong (chạy vào Handler)
		c.Next()
	}
}
