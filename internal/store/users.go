package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Role is a user's permission level.
type Role string

// Supported roles.
const (
	RoleAdmin  Role = "admin"
	RoleViewer Role = "viewer"
)

// ParseRole converts a string into a Role.
func ParseRole(value string) (Role, error) {
	switch Role(value) {
	case RoleAdmin, RoleViewer:
		return Role(value), nil
	default:
		return "", fmt.Errorf("unknown role %q", value)
	}
}

// User is a web interface account.
type User struct {
	ID           int64
	Username     string
	PasswordHash string
	Role         Role
	Language     string
	CreatedAt    time.Time
}

// IsAdmin reports whether the user may change state.
func (u User) IsAdmin() bool {
	return u.Role == RoleAdmin
}

const userColumns = "id, username, password_hash, role, language, created_at"

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var user User
	var created int64
	if err := row.Scan(&user.ID, &user.Username, &user.PasswordHash, &user.Role, &user.Language, &created); err != nil {
		return User{}, err
	}
	user.CreatedAt = fromUnix(created)
	return user, nil
}

// UserByName returns the user with the given login name.
func (q Queries) UserByName(ctx context.Context, username string) (User, error) {
	user, err := scanUser(q.q.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE username = ?", username))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("get user: %w", err)
	}
	return user, nil
}

// UserByID returns the user with the given id.
func (q Queries) UserByID(ctx context.Context, id int64) (User, error) {
	user, err := scanUser(q.q.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("get user: %w", err)
	}
	return user, nil
}

// ListUsers returns all users ordered by name.
func (q Queries) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT "+userColumns+" FROM users ORDER BY username")
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		user, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		users = append(users, user)
	}
	return users, rows.Err()
}

// CountAdmins returns the number of administrators.
func (q Queries) CountAdmins(ctx context.Context) (int, error) {
	var count int
	if err := q.q.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE role = ?", RoleAdmin).Scan(&count); err != nil {
		return 0, fmt.Errorf("count admins: %w", err)
	}
	return count, nil
}

// CreateUser inserts a new user and returns its id.
func (q Queries) CreateUser(ctx context.Context, username, passwordHash string, role Role, now time.Time) (int64, error) {
	id, err := insertID(q.q.ExecContext(ctx,
		"INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
		username, passwordHash, role, unixTime(now)))
	if err != nil {
		return 0, fmt.Errorf("create user: %w", err)
	}
	return id, nil
}

// SetUserPassword replaces the password hash of a user.
func (q Queries) SetUserPassword(ctx context.Context, id int64, passwordHash string) error {
	return wrap("set password", affectedOne(q.q.ExecContext(ctx,
		"UPDATE users SET password_hash = ? WHERE id = ?", passwordHash, id)))
}

// SetUserRole changes the role of a user.
func (q Queries) SetUserRole(ctx context.Context, id int64, role Role) error {
	return wrap("set role", affectedOne(q.q.ExecContext(ctx,
		"UPDATE users SET role = ? WHERE id = ?", role, id)))
}

// SetUserLanguage changes the preferred language of a user.
func (q Queries) SetUserLanguage(ctx context.Context, id int64, language string) error {
	return wrap("set language", affectedOne(q.q.ExecContext(ctx,
		"UPDATE users SET language = ? WHERE id = ?", language, id)))
}

// DeleteUser removes a user.
func (q Queries) DeleteUser(ctx context.Context, id int64) error {
	return wrap("delete user", affectedOne(q.q.ExecContext(ctx, "DELETE FROM users WHERE id = ?", id)))
}

func wrap(action string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrConflict) {
		return err
	}
	return fmt.Errorf("%s: %w", action, err)
}
