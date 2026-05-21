package config

import (
	"github.com/spf13/viper"
)

type Config struct {
	ServerPort string `mapstructure:"SERVER_PORT"`
	ServerMode string `mapstructure:"SERVER_MODE"`

	DBHost     string `mapstructure:"DB_HOST"`
	DBPort     string `mapstructure:"DB_PORT"`
	DBUser     string `mapstructure:"DB_USER"`
	DBPassword string `mapstructure:"DB_PASSWORD"`
	DBName     string `mapstructure:"DB_NAME"`
	DBSSLMode  string `mapstructure:"DB_SSLMODE"`

	RedisHost     string `mapstructure:"REDIS_HOST"`
	RedisPort     string `mapstructure:"REDIS_PORT"`
	RedisPassword string `mapstructure:"REDIS_PASSWORD"`

	KafkaBrokers       string `mapstructure:"KAFKA_BROKERS"`
	KafkaScanGroup     string `mapstructure:"KAFKA_SCAN_GROUP"`
	KafkaEndpointGroup string `mapstructure:"KAFKA_ENDPOINT_GROUP"`
	KafkaApiVulnGroup  string `mapstructure:"KAFKA_API_VULN_GROUP"`
	KafkaPartitions    int    `mapstructure:"KAFKA_PARTITIONS"`
	JWTSecret          string `mapstructure:"JWT_SECRET"`
	WorkerPoolSize     int    `mapstructure:"WORKER_POOL_SIZE"`
	MaxConnsPerHost    int    `mapstructure:"MAX_CONNS_PER_HOST"`
	DeduplicateHeaders bool   `mapstructure:"DEDUPLICATE_HEADERS"`

	RulesDir                 string `mapstructure:"RULES_DIR"`
	DefaultRPS               int    `mapstructure:"DEFAULT_RPS"`
	DefaultMaxPayloads       int    `mapstructure:"DEFAULT_MAX_PAYLOADS"`
	MaxComprehensivePayloads int    `mapstructure:"MAX_COMPREHENSIVE_PAYLOADS"`
	DefaultCrawlDepth        int    `mapstructure:"DEFAULT_CRAWL_DEPTH"`
	MaxCrawlDepth            int    `mapstructure:"MAX_CRAWL_DEPTH"`
	MaxScanDuration          string `mapstructure:"MAX_SCAN_DURATION"`
	ProgressPollInterval     string `mapstructure:"PROGRESS_POLL_INTERVAL"`
	MaxXssSafeCapping        int    `mapstructure:"MAX_XSS_SAFE_CAPPING"`
	MaxSqliSafeCapping       int    `mapstructure:"MAX_SQLI_SAFE_CAPPING"`
	MaxSecondaryCapping      int    `mapstructure:"MAX_SECONDARY_CAPPING"`
	MetricsPort              string `mapstructure:"METRICS_PORT"`
}

func LoadConfig(path string) (*Config, error) {
	viper.AddConfigPath(path)
	viper.SetConfigName(".env")
	viper.SetConfigType("env")

	viper.AutomaticEnv()

	err := viper.ReadInConfig()
	if err != nil {
		return nil, err
	}

	var config Config
	err = viper.Unmarshal(&config)
	if err != nil {
		return nil, err
	}

	return &config, nil
}
