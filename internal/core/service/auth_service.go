package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/pkg/auth"
	"golang.org/x/crypto/bcrypt"
)

type AuthService interface {
	Login(ctx context.Context, username string, password string, jwtSecret string) (string, error)
}

type authService struct {
	userRepo repository.UserRepository
}

func NewAuthService(userRepo repository.UserRepository) AuthService {
	return &authService{userRepo: userRepo}
}

func (s *authService) Login(ctx context.Context, username string, password string, jwtSecret string) (string, error) {

	user, err := s.userRepo.GetByUsername(ctx, username)
	if err != nil {
		fmt.Println("DEBUG - Lỗi truy vấn DB:", err)
		return "", errors.New("sai tài khoản hoặc mật khẩu")
	}

	fmt.Println("DEBUG - Hash kéo từ DB lên là:", user.PasswordHash)
	err = bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password))
	if err != nil {
		fmt.Println("DEBUG - Lỗi Bcrypt từ chối:", err)
		return "", errors.New("sai tài khoản hoặc mật khẩu")
	}

	token, err := auth.GenerateToken(user.ID.String(), user.Username, user.Role, jwtSecret)
	if err != nil {
		return "", errors.New("hệ thống không thể cấp token lúc này")
	}

	return token, nil
}
