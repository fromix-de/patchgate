package web

import (
	"context"
	"fmt"
	"net/http"
	"unicode/utf8"

	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

const maxPasswordBytes = 72 // bcrypt ignores everything beyond 72 bytes

type usersPage struct {
	Users []store.User
	Roles []store.Role
}

type auditPage struct {
	Entries    []store.AuditEntry
	NextBefore int64
}

var roles = []store.Role{store.RoleAdmin, store.RoleViewer}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.Q().ListUsers(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderer.render(w, r, http.StatusOK, "users", "nav.users", usersPage{Users: users, Roles: roles})
}

// checkPassword enforces the configured password policy.
func (s *Server) checkPassword(password string) error {
	if utf8.RuneCountInString(password) < s.conf().Auth.MinPasswordLength || len(password) > maxPasswordBytes {
		return errWeakPassword
	}
	return nil
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	username, err := validate.Username(r.PostFormValue("username"))
	if err != nil {
		s.fail(w, r, "/users", err)
		return
	}
	role, err := store.ParseRole(r.PostFormValue("role"))
	if err != nil {
		s.fail(w, r, "/users", errInvalidInput)
		return
	}
	password := r.PostFormValue("password")
	if err := s.checkPassword(password); err != nil {
		s.fail(w, r, "/users", err)
		return
	}
	hash, err := HashPassword(password, s.conf().Auth.BcryptCost)
	if err != nil {
		s.fail(w, r, "/users", err)
		return
	}
	ctx := r.Context()
	err = s.store.InTx(ctx, func(q store.Queries) error {
		if _, err := q.CreateUser(ctx, username, hash, role, s.now()); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "user.create", fmt.Sprintf("%s role=%s", username, role))
	})
	if err != nil {
		s.fail(w, r, "/users", err)
		return
	}
	redirect(w, r, "/users", "saved")
}

// handleUpdateUser changes the role and optionally resets the password.
func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	role, err := store.ParseRole(r.PostFormValue("role"))
	if err != nil {
		s.fail(w, r, "/users", errInvalidInput)
		return
	}
	password := r.PostFormValue("password")
	var hash string
	if password != "" {
		if err := s.checkPassword(password); err != nil {
			s.fail(w, r, "/users", err)
			return
		}
		if hash, err = HashPassword(password, s.conf().Auth.BcryptCost); err != nil {
			s.fail(w, r, "/users", err)
			return
		}
	}
	ctx := r.Context()
	var username string
	err = s.store.InTx(ctx, func(q store.Queries) error {
		user, err := q.UserByID(ctx, id)
		if err != nil {
			return err
		}
		username = user.Username
		if err := keepAnAdmin(ctx, q, user, role); err != nil {
			return err
		}
		if err := q.SetUserRole(ctx, id, role); err != nil {
			return err
		}
		if hash != "" {
			if err := q.SetUserPassword(ctx, id, hash); err != nil {
				return err
			}
		}
		return s.audit(ctx, q, r, "user.update", fmt.Sprintf("%s role=%s password_reset=%t", user.Username, role, hash != ""))
	})
	if err != nil {
		s.fail(w, r, "/users", err)
		return
	}
	s.auth.Forget(username)
	redirect(w, r, "/users", "saved")
}

// keepAnAdmin refuses to remove the role of the last administrator.
func keepAnAdmin(ctx context.Context, q store.Queries, user store.User, newRole store.Role) error {
	if !user.IsAdmin() || newRole == store.RoleAdmin {
		return nil
	}
	admins, err := q.CountAdmins(ctx)
	if err != nil {
		return err
	}
	if admins <= 1 {
		return errLastAdmin
	}
	return nil
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	if id == currentUser(r).ID {
		s.fail(w, r, "/users", errInvalidInput)
		return
	}
	ctx := r.Context()
	var username string
	err := s.store.InTx(ctx, func(q store.Queries) error {
		user, err := q.UserByID(ctx, id)
		if err != nil {
			return err
		}
		username = user.Username
		if err := keepAnAdmin(ctx, q, user, store.RoleViewer); err != nil {
			return err
		}
		if err := q.DeleteUser(ctx, id); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "user.delete", user.Username)
	})
	if err != nil {
		s.fail(w, r, "/users", err)
		return
	}
	s.auth.Forget(username)
	redirect(w, r, "/users", "deleted")
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	s.renderer.render(w, r, http.StatusOK, "account", "account.title", nil)
}

// handleUpdateAccount lets every user change their language and password.
func (s *Server) handleUpdateAccount(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	language := r.PostFormValue("language")
	if language != "" && !s.catalog.Has(language) {
		s.fail(w, r, "/account", errInvalidInput)
		return
	}
	newPassword := r.PostFormValue("new_password")
	var hash string
	if newPassword != "" {
		if !CheckPassword(user.PasswordHash, r.PostFormValue("current_password")) {
			s.fail(w, r, "/account", errBadPassword)
			return
		}
		if err := s.checkPassword(newPassword); err != nil {
			s.fail(w, r, "/account", err)
			return
		}
		var err error
		if hash, err = HashPassword(newPassword, s.conf().Auth.BcryptCost); err != nil {
			s.fail(w, r, "/account", err)
			return
		}
	}
	ctx := r.Context()
	err := s.store.InTx(ctx, func(q store.Queries) error {
		if err := q.SetUserLanguage(ctx, user.ID, language); err != nil {
			return err
		}
		if hash != "" {
			if err := q.SetUserPassword(ctx, user.ID, hash); err != nil {
				return err
			}
		}
		return s.audit(ctx, q, r, "account.update", fmt.Sprintf("language=%q password_changed=%t", language, hash != ""))
	})
	if err != nil {
		s.fail(w, r, "/account", err)
		return
	}
	s.auth.Forget(user.Username)
	redirect(w, r, "/account", "saved")
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	entries, err := s.store.Q().ListAudit(r.Context(), queryID(r, "before"), s.conf().UI.PageSize)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	data := auditPage{Entries: entries}
	if len(entries) == s.conf().UI.PageSize {
		data.NextBefore = entries[len(entries)-1].ID
	}
	s.renderer.render(w, r, http.StatusOK, "audit", "nav.audit", data)
}
