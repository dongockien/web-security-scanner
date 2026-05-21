package kafka

import (
	"fmt"
	"github.com/IBM/sarama"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"go.uber.org/zap"
)

// EnsureTopics đảm bảo các topic cần thiết tồn tại với cấu hình linh hoạt
func EnsureTopics(brokers []string, partitions int, highThroughputTopics []string, normalTopics []string) error {
	config := sarama.NewConfig()
	config.Version = sarama.V3_0_0_0
	
	admin, err := sarama.NewClusterAdmin(brokers, config)
	if err != nil {
		return fmt.Errorf("không thể khởi tạo Kafka Admin: %w", err)
	}
	defer admin.Close()

	// Lấy danh sách topic hiện tại
	existingTopics, err := admin.ListTopics()
	if err != nil {
		return fmt.Errorf("không thể lấy danh sách topic: %w", err)
	}

	// 1. Xử lý các topic cần hiệu năng cao (Nhiều Partitions)
	for _, topic := range highThroughputTopics {
		if topic == "" { continue }
		if err := manageTopic(admin, topic, int32(partitions), existingTopics); err != nil {
			return err
		}
	}

	// 2. Xử lý các topic điều phối/sự kiện thường (1 Partition)
	for _, topic := range normalTopics {
		if topic == "" { continue }
		if err := manageTopic(admin, topic, 1, existingTopics); err != nil {
			return err
		}
	}

	return nil
}

func manageTopic(admin sarama.ClusterAdmin, topic string, numPartitions int32, existing map[string]sarama.TopicDetail) error {
	if detail, exists := existing[topic]; !exists {
		logger.Log.Info("Đang tạo Kafka topic mới", 
			zap.String("topic", topic), 
			zap.Int32("partitions", numPartitions))
		
		err := admin.CreateTopic(topic, &sarama.TopicDetail{
			NumPartitions:     numPartitions,
			ReplicationFactor: 1,
		}, false)
		if err != nil {
			return fmt.Errorf("lỗi tạo topic %s: %w", topic, err)
		}
	} else {
		if detail.NumPartitions < numPartitions {
			logger.Log.Info("Đang tự động nâng cấp số lượng Partition", 
				zap.String("topic", topic),
				zap.Int32("current", detail.NumPartitions),
				zap.Int32("target", numPartitions))
			
			err := admin.CreatePartitions(topic, numPartitions, nil, false)
			if err != nil {
				logger.Log.Error("Không thể tự động tăng Partition. Hãy kiểm tra quyền quản trị Kafka.", 
					zap.String("topic", topic), zap.Error(err))
			}
		}
	}
	return nil
}
