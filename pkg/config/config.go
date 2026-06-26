package config

import (
	"fmt"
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
	KafkaAPIVulnGroup  string `mapstructure:"KAFKA_API_VULN_GROUP"`
	KafkaPartitions    int    `mapstructure:"KAFKA_PARTITIONS"`
	JWTSecret          string `mapstructure:"JWT_SECRET"`
	SessionHMACKey     string `mapstructure:"SESSION_HMAC_KEY"`
	WorkerPoolSize     int    `mapstructure:"WORKER_POOL_SIZE"`
	PassivePoolSize    int    `mapstructure:"PASSIVE_POOL_SIZE"`
	ActivePoolSize     int    `mapstructure:"ACTIVE_POOL_SIZE"`
	DispatcherPoolSize int    `mapstructure:"DISPATCHER_POOL_SIZE"`
	MaxConnsPerHost    int    `mapstructure:"MAX_CONNS_PER_HOST"`
	DeduplicateHeaders bool   `mapstructure:"DEDUPLICATE_HEADERS"`
	AllowInvalidTLS    bool   `mapstructure:"ALLOW_INVALID_TLS"`

	RulesDir                 string `mapstructure:"RULES_DIR"`
	DefaultRPS               int    `mapstructure:"DEFAULT_RPS"`
	DefaultMaxPayloads       int    `mapstructure:"DEFAULT_MAX_PAYLOADS"`
	MaxComprehensivePayloads int    `mapstructure:"MAX_COMPREHENSIVE_PAYLOADS"`
	DefaultCrawlDepth        int    `mapstructure:"DEFAULT_CRAWL_DEPTH"`
	MaxCrawlDepth            int    `mapstructure:"MAX_CRAWL_DEPTH"`
	MaxScanDuration          string `mapstructure:"MAX_SCAN_DURATION"`
	LoginTimeout             string `mapstructure:"LOGIN_TIMEOUT"`
	ProgressPollInterval     string `mapstructure:"PROGRESS_POLL_INTERVAL"`
	MaxXSSSafeCapping        int    `mapstructure:"MAX_XSS_SAFE_CAPPING"`
	MaxSQLiSafeCapping       int    `mapstructure:"MAX_SQLI_SAFE_CAPPING"`
	MaxSecondaryCapping      int    `mapstructure:"MAX_SECONDARY_CAPPING"`
	MetricsPort              string `mapstructure:"METRICS_PORT"`
	TaskTimeout              string `mapstructure:"TASK_TIMEOUT"`
	DBTimeout                string `mapstructure:"DB_TIMEOUT"`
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

	if config.SessionHMACKey == "" {
		return nil, fmt.Errorf("FATAL: SESSION_HMAC_KEY is required but not set. The system refuses to start in order to prevent Credential leakage in Session Cache")
	}

	return &config, nil
}
