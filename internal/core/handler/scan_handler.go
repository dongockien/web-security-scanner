package handler

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/service"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/metrics"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

type ScanHandler struct {
	scanService service.ScanService
	l           *zap.Logger
}

func NewScanHandler(s service.ScanService) *ScanHandler {
	return &ScanHandler{
		scanService: s,
		l:           logger.Named("api"),
	}
}

type CreateScanRequest struct {
	TargetURL string            `json:"target_url" binding:"required,url"`
	Config    domain.ScanConfig `json:"config"`
}

func (h *ScanHandler) CreateScan(c *gin.Context) {
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields() // Chặn trường lạ, tránh drift

	var req CreateScanRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Cấu trúc config không hợp lệ"})
		return
	}

	if req.TargetURL == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Dữ liệu không hợp lệ hoặc URL sai định dạng"})
		return
	}

	// Hợp nhất (Hydrate)
	finalConfig := domain.HydrateScanConfig(req.Config)
	configBytes, _ := json.Marshal(finalConfig)

	// LẤY USER_ID TỪ MIDDLEWARE ĐỂ TRUYỀN XUỐNG SERVICE
	userIDStr := c.GetString("user_id")
	userID, _ := uuid.Parse(userIDStr)

	// Truyền userID vào hàm
	scan, err := h.scanService.CreateScan(c.Request.Context(), userID, req.TargetURL, string(configBytes))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể tạo phiên quét tại thời điểm này"})
		return
	}
	metrics.TotalScansCreated.Inc()
	c.JSON(http.StatusAccepted, gin.H{
		"message": "Đã tiếp nhận yêu cầu quét",
		"data":    scan,
	})
}

type VulnInstance struct {
	URL        string  `json:"url"`
	Parameter  string  `json:"parameter"`
	Payload    string  `json:"payload"`
	Evidence   string  `json:"evidence"`
	Confidence float64 `json:"confidence"`
	Context    string  `json:"context"`
	CWE        string  `json:"cwe"`
}

type GroupedVuln struct {
	Type      string         `json:"type"`
	Severity  string         `json:"severity"`
	Count     int            `json:"count"`
	Instances []VulnInstance `json:"instances"`
}

func (h *ScanHandler) GetScan(c *gin.Context) {
	id := c.Param("id")
	userIDStr := c.GetString("user_id")

	h.l.Info("Bắt đầu xử lý Request GetScan", zap.String("scan_id", id), zap.String("user_id", userIDStr))

	userID, parseErr := uuid.Parse(userIDStr)
	if parseErr != nil {
		h.l.Error("Lỗi parse userID từ token", zap.Error(parseErr), zap.String("user_id_str", userIDStr))
		c.JSON(http.StatusBadRequest, gin.H{"error": "Dữ liệu xác thực không hợp lệ"})
		return
	}
	scan, vulns, err := h.scanService.GetScanResult(c.Request.Context(), userID, id)
	if err != nil {
		h.l.Error("Lỗi từ Service khi lấy ScanResult", zap.Error(err), zap.String("scan_id", id))
		c.JSON(http.StatusNotFound, gin.H{"error": "Không tìm thấy phiên quét hoặc ID không hợp lệ"})
		return
	}
	h.l.Info("Nhận dữ liệu từ Service thành công", zap.Int("vulns_count_from_service", len(vulns)))
	groupedMap := make(map[string]*GroupedVuln)

	for _, v := range vulns {
		key := string(v.Category) + "_" + v.Severity

		if _, exists := groupedMap[key]; !exists {
			groupedMap[key] = &GroupedVuln{
				Type:      string(v.Category),
				Severity:  v.Severity,
				Count:     0,
				Instances: []VulnInstance{},
			}
		}
		groupedMap[key].Count++
		groupedMap[key].Instances = append(groupedMap[key].Instances, VulnInstance{
			URL:        v.URL,
			Parameter:  v.Parameter,
			Payload:    v.Payload,
			Evidence:   v.Evidence,
			Confidence: v.Confidence,
			Context:    v.Context,
			CWE:        v.CWE,
		})
	}

	groupedResult := make([]GroupedVuln, 0)
	severityCounts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	for _, group := range groupedMap {
		groupedResult = append(groupedResult, *group)
		severityCounts[group.Severity] += group.Count
	}
	
	type ScanResponse struct {
		*domain.Scan
		SeverityCounts map[string]int `json:"severity_counts"`
	}
	
	respScan := ScanResponse{
		Scan:           scan,
		SeverityCounts: severityCounts,
	}

	h.l.Info("Hoàn tất gom nhóm dữ liệu trả về", zap.Int("grouped_categories", len(groupedResult)))
	c.JSON(http.StatusOK, gin.H{
		"message":         "Thành công",
		"scan":            respScan,
		"vulnerabilities": groupedResult,
	})
}
func (h *ScanHandler) GetScans(c *gin.Context) {
	pageStr := c.DefaultQuery("page", "1")
	limitStr := c.DefaultQuery("limit", "10")
	search := c.Query("search")
	statusFilter := c.DefaultQuery("status", "all")

	page, _ := strconv.Atoi(pageStr)
	limit, _ := strconv.Atoi(limitStr)

	userIDStr := c.GetString("user_id")
	userID, _ := uuid.Parse(userIDStr)
	scans, total, err := h.scanService.GetScans(c.Request.Context(), userID, page, limit, search, statusFilter)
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
func (h *ScanHandler) GetScanSummary(c *gin.Context) {
	scanID := c.Param("id")
	userIDStr := c.GetString("user_id")
	userID, _ := uuid.Parse(userIDStr)
	summary, err := h.scanService.GetScanSummary(c.Request.Context(), userID, scanID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Lỗi khi lấy báo cáo thống kê"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Thành công",
		"data":    summary,
	})
}

func (h *ScanHandler) CancelScan(c *gin.Context) {
	scanID := c.Param("id")
	userIDStr := c.GetString("user_id")
	userID, err := uuid.Parse(userIDStr)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Lỗi xác thực người dùng"})
		return
	}

	h.l.Info("Bắt đầu xử lý Request Hủy Scan", zap.String("scan_id", scanID))

	err = h.scanService.CancelScan(c.Request.Context(), userID, scanID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Đã gửi tín hiệu Terminate tới toàn bộ cluster. Phiên quét sẽ dừng lại ngay lập tức.",
	})
}

func (h *ScanHandler) PauseScan(c *gin.Context) {
	scanID := c.Param("id")
	userIDStr := c.GetString("user_id")
	userID, _ := uuid.Parse(userIDStr)

	err := h.scanService.PauseScan(c.Request.Context(), userID, scanID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Đã gửi tín hiệu PAUSE. Worker sẽ tạm nghỉ sau khi hoàn tất các tác vụ dở dang.",
	})
}

func (h *ScanHandler) ResumeScan(c *gin.Context) {
	scanID := c.Param("id")
	userIDStr := c.GetString("user_id")
	userID, _ := uuid.Parse(userIDStr)

	err := h.scanService.ResumeScan(c.Request.Context(), userID, scanID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Đã gửi tín hiệu RESUME. Phiên quét đang được tái khởi động từ Checkpoint gần nhất.",
	})
}
