package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
	goredis "github.com/redis/go-redis/v9"
	"github.com/ulule/limiter/v3"
	sredis "github.com/ulule/limiter/v3/drivers/store/redis"
)

func RateLimit(redisClient *goredis.Client, rateStr string) gin.HandlerFunc {
	rate, err := limiter.NewRateFromFormatted(rateStr)
	if err != nil {
		panic(err)
	}

	store, err := sredis.NewStoreWithOptions(redisClient, limiter.StoreOptions{
		Prefix: "rate_limit_api:",
	})
	if err != nil {
		panic(err)
	}

	instance := limiter.New(store, rate)

	return func(c *gin.Context) {
		ip := c.ClientIP()
		limitContext, err := instance.Get(c.Request.Context(), ip)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "Lỗi hệ thống Rate Limit"})
			return
		}

		if limitContext.Reached {
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
				"error": "Phát hiện dấu hiệu spam. Bạn thao tác quá nhanh, vui lòng thử lại sau 1 phút!",
			})
			return
		}
		c.Next()
	}
}
