package httpapi

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/labstack/echo/v4"
	echoMiddleware "github.com/labstack/echo/v4/middleware"
	"github.com/melkeydev/femProject/internal/store"
	"github.com/melkeydev/femProject/internal/tokens"
	"github.com/melkeydev/femProject/migrations"
)

const userContextKey = "user"

type Server struct {
	validate *validator.Validate

	workouts *store.PostgresWorkoutStore
	users    *store.PostgresUserStore
	tokens   *store.PostgresTokenStore
}

func New() (*Server, error) {
	db, err := store.Open()
	if err != nil {
		return nil, err
	}

	if err := store.MigrateFS(db, migrations.FS, "."); err != nil {
		_ = db.Close()
		return nil, err
	}

	validate := validator.New(validator.WithRequiredStructEnabled())
	return &Server{
		validate: validate,
		workouts: &store.PostgresWorkoutStore{DB: db},
		users:    &store.PostgresUserStore{DB: db},
		tokens:   &store.PostgresTokenStore{DB: db},
	}, nil
}

func (s *Server) Close() error {
	return s.workouts.DB.Close()
}

func (s *Server) Router() *echo.Echo {
	e := echo.New()
	e.HideBanner = true
	e.Validator = s
	e.HTTPErrorHandler = s.errorHandler
	e.Use(echoMiddleware.RequestID(), echoMiddleware.Recover(), echoMiddleware.CORS())
	e.Use(echoMiddleware.LoggerWithConfig(echoMiddleware.LoggerConfig{
		Format: `{"time":"${time_rfc3339}","id":"${id}","remote_ip":"${remote_ip}","method":"${method}","uri":"${uri}","status":${status},"error":"${error}","latency":"${latency_human}"}` + "\n",
		Output: os.Stdout,
	}))

	e.GET("/health", s.healthCheck)
	e.POST("/users", s.registerUser)
	e.POST("/tokens/authentication", s.createToken)

	workouts := e.Group("/workouts", s.authenticate, s.requireUser)
	workouts.GET("/:id", s.getWorkout)
	workouts.POST("", s.createWorkout)
	workouts.PUT("/:id", s.updateWorkout)
	workouts.DELETE("/:id", s.deleteWorkout)

	return e
}

func (s *Server) Validate(i any) error {
	return s.validate.Struct(i)
}

func (s *Server) errorHandler(err error, c echo.Context) {
	if c.Response().Committed {
		return
	}

	status := http.StatusInternalServerError
	message := http.StatusText(status)

	var httpErr *echo.HTTPError
	if errors.As(err, &httpErr) {
		status = httpErr.Code
		switch value := httpErr.Message.(type) {
		case string:
			message = value
		case error:
			message = value.Error()
		case nil:
			message = http.StatusText(status)
		default:
			message = fmt.Sprint(value)
		}
	}

	_ = c.JSON(status, echo.Map{"error": message})
}

func (s *Server) bindAndValidate(c echo.Context, dst any) error {
	if err := c.Bind(dst); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request payload")
	}
	if err := c.Validate(dst); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	return nil
}

func (s *Server) healthCheck(c echo.Context) error {
	return c.JSON(http.StatusOK, echo.Map{"status": "available"})
}

func (s *Server) registerUser(c echo.Context) error {
	var req struct {
		Username string `json:"username" validate:"required,max=50"`
		Email    string `json:"email" validate:"required,email"`
		Password string `json:"password" validate:"required,min=8"`
		Bio      string `json:"bio"`
	}
	if err := s.bindAndValidate(c, &req); err != nil {
		return err
	}

	user := &store.User{Username: req.Username, Email: req.Email, Bio: req.Bio}
	if err := user.PasswordHash.Set(req.Password); err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "failed to hash password")
	}
	if err := s.users.CreateUser(user); err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "failed to create user")
	}

	return c.JSON(http.StatusCreated, echo.Map{"user": user})
}

func (s *Server) createToken(c echo.Context) error {
	var req struct {
		Username string `json:"username" validate:"required"`
		Password string `json:"password" validate:"required"`
	}
	if err := s.bindAndValidate(c, &req); err != nil {
		return err
	}

	user, err := s.users.GetUserByUsername(req.Username)
	if err != nil || user == nil {
		return echo.NewHTTPError(http.StatusUnauthorized, "invalid credentials")
	}

	matched, err := user.PasswordHash.Matches(req.Password)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "failed to verify password")
	}
	if !matched {
		return echo.NewHTTPError(http.StatusUnauthorized, "invalid credentials")
	}

	token, err := s.tokens.CreateNewToken(user.ID, 24*time.Hour, tokens.ScopeAuth)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "failed to create token")
	}

	return c.JSON(http.StatusCreated, echo.Map{"auth_token": token})
}

func (s *Server) authenticate(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		authorization := c.Request().Header.Get(echo.HeaderAuthorization)
		if authorization == "" {
			c.Set(userContextKey, store.AnonymousUser)
			return next(c)
		}

		scheme, token, ok := strings.Cut(authorization, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
			return echo.NewHTTPError(http.StatusUnauthorized, "invalid authorization header")
		}

		user, err := s.users.GetUserToken(tokens.ScopeAuth, token)
		if err != nil {
			return echo.NewHTTPError(http.StatusUnauthorized, "invalid token")
		}
		if user == nil {
			return echo.NewHTTPError(http.StatusUnauthorized, "token expired or invalid")
		}

		c.Set(userContextKey, user)
		return next(c)
	}
}

func (s *Server) requireUser(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		user, _ := c.Get(userContextKey).(*store.User)
		if user == nil || user.IsAnonymous() {
			return echo.NewHTTPError(http.StatusUnauthorized, "you must be logged in to access this route")
		}
		return next(c)
	}
}

func (s *Server) loadWorkout(c echo.Context) (*store.Workout, int64, error) {
	workoutID, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		return nil, 0, echo.NewHTTPError(http.StatusBadRequest, "invalid workout id")
	}

	workout, err := s.workouts.GetWorkoutByID(workoutID)
	if err != nil {
		return nil, 0, echo.NewHTTPError(http.StatusInternalServerError, "failed to load workout")
	}
	if workout == nil {
		return nil, 0, echo.NewHTTPError(http.StatusNotFound, "workout does not exist")
	}

	return workout, workoutID, nil
}

func (s *Server) authorizeWorkout(c echo.Context, workoutID int64) error {
	ownerID, err := s.workouts.GetWorkoutOwner(workoutID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return echo.NewHTTPError(http.StatusNotFound, "workout does not exist")
		}
		return echo.NewHTTPError(http.StatusInternalServerError, "failed to load workout owner")
	}

	user, _ := c.Get(userContextKey).(*store.User)
	if user == nil || ownerID != user.ID {
		return echo.NewHTTPError(http.StatusForbidden, "you are not authorized to modify this workout")
	}

	return nil
}

func (s *Server) getWorkout(c echo.Context) error {
	workout, _, err := s.loadWorkout(c)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, echo.Map{"workout": workout})
}

func (s *Server) createWorkout(c echo.Context) error {
	var req struct {
		Title           string               `json:"title" validate:"required,max=255"`
		Description     string               `json:"description"`
		DurationMinutes int                  `json:"duration_minutes" validate:"required,gt=0"`
		CaloriesBurned  int                  `json:"calories_burned" validate:"gte=0"`
		Entries         []store.WorkoutEntry `json:"entries" validate:"required,min=1"`
	}
	if err := s.bindAndValidate(c, &req); err != nil {
		return err
	}
	for _, entry := range req.Entries {
		if entry.ExerciseName == "" || entry.Sets <= 0 || ((entry.Reps == nil) == (entry.DurationSeconds == nil)) {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid workout entry")
		}
	}

	user, _ := c.Get(userContextKey).(*store.User)
	workout := &store.Workout{
		UserID:          user.ID,
		Title:           req.Title,
		Description:     req.Description,
		DurationMinutes: req.DurationMinutes,
		CaloriesBurned:  req.CaloriesBurned,
		Entries:         req.Entries,
	}

	created, err := s.workouts.CreateWorkout(workout)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "failed to create workout")
	}

	return c.JSON(http.StatusCreated, echo.Map{"workout": created})
}

func (s *Server) updateWorkout(c echo.Context) error {
	workout, workoutID, err := s.loadWorkout(c)
	if err != nil {
		return err
	}
	if err := s.authorizeWorkout(c, workoutID); err != nil {
		return err
	}

	var req struct {
		Title           *string              `json:"title" validate:"omitempty,max=255"`
		Description     *string              `json:"description"`
		DurationMinutes *int                 `json:"duration_minutes" validate:"omitempty,gt=0"`
		CaloriesBurned  *int                 `json:"calories_burned" validate:"omitempty,gte=0"`
		Entries         []store.WorkoutEntry `json:"entries"`
	}
	if err := s.bindAndValidate(c, &req); err != nil {
		return err
	}
	if req.Entries != nil {
		for idx, entry := range req.Entries {
			if entry.ExerciseName == "" || entry.Sets <= 0 || ((entry.Reps == nil) == (entry.DurationSeconds == nil)) {
				return echo.NewHTTPError(http.StatusBadRequest, fmt.Sprintf("entry %d is invalid", idx+1))
			}
		}
	}

	if req.Title != nil {
		workout.Title = *req.Title
	}
	if req.Description != nil {
		workout.Description = *req.Description
	}
	if req.DurationMinutes != nil {
		workout.DurationMinutes = *req.DurationMinutes
	}
	if req.CaloriesBurned != nil {
		workout.CaloriesBurned = *req.CaloriesBurned
	}
	if req.Entries != nil {
		workout.Entries = req.Entries
	}

	if err := s.workouts.UpdateWorkout(workout); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return echo.NewHTTPError(http.StatusNotFound, "workout does not exist")
		}
		return echo.NewHTTPError(http.StatusInternalServerError, "failed to update workout")
	}

	return c.JSON(http.StatusOK, echo.Map{"workout": workout})
}

func (s *Server) deleteWorkout(c echo.Context) error {
	_, workoutID, err := s.loadWorkout(c)
	if err != nil {
		return err
	}
	if err := s.authorizeWorkout(c, workoutID); err != nil {
		return err
	}

	if err := s.workouts.DeleteWorkout(workoutID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return echo.NewHTTPError(http.StatusNotFound, "workout does not exist")
		}
		return echo.NewHTTPError(http.StatusInternalServerError, "failed to delete workout")
	}

	return c.NoContent(http.StatusNoContent)
}
