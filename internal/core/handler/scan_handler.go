package handler

import (
	"net/http"
	"strconv"

	"github.com/dongockien/web-security-scanner/internal/core/service"
	"github.com/gin-gonic/gin"
)

type ScanHandler struct {
	scanService service.ScanService
}

func NewScanHandler(scanService service.ScanService) *ScanHandler {
	return &ScanHandler{scanService: scanService}
}

type CreateScanRequest struct {
	TargetURL string `json:"target_url" binding:"required,url"`
	Config    string `json:"config"`
}

func (h *ScanHandler) CreateScan(c *gin.Context) {
	var req CreateScanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Dữ liệu không hợp lệ hoặc URL sai định dạng"})
		return
	}

	if req.Config == "" {
		req.Config = "{}"
	}

	scan, err := h.scanService.CreateScan(c.Request.Context(), req.TargetURL, req.Config)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể tạo phiên quét tại thời điểm này"})
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"message": "Đã tiếp nhận yêu cầu quét",
		"data":    scan,
	})
}

func (h *ScanHandler) GetScan(c *gin.Context) {
	id := c.Param("id")

	scan, vulns, err := h.scanService.GetScanResult(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Không tìm thấy phiên quét hoặc ID không hợp lệ"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"scan":            scan,
		"vulnerabilities": vulns,
	})
}
func (h *ScanHandler) GetScans(c *gin.Context) {
	pageStr := c.DefaultQuery("page", "1")
	limitStr := c.DefaultQuery("limit", "10")

	page, _ := strconv.Atoi(pageStr)
	limit, _ := strconv.Atoi(limitStr)

	scans, total, err := h.scanService.GetScans(c.Request.Context(), page, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể lấy danh sách phiên quét"})
		return
	}

	totalPages := total / limit
	if total%limit != 0 {
		totalPages++
	}

	c.JSON(http.StatusOK, gin.H{
		"data": scans,
		"meta": gin.H{
			"total_records": total,
			"total_pages":   totalPages,
			"current_page":  page,
			"limit":         limit,
		},
	})
}
