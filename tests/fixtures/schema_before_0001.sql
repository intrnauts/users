-- The schema the package's models created just before migration 0001 was added
-- (users/models.py at f17cd7d^). tests/test_migrations.py starts from it.
-- It's history: don't update it when the models change.

CREATE SCHEMA users;

CREATE TABLE users.permissions (
	id SERIAL NOT NULL, 
	name VARCHAR(100) NOT NULL, 
	resource VARCHAR(100) NOT NULL, 
	action VARCHAR(50) NOT NULL, 
	description TEXT, 
	PRIMARY KEY (id)
);

CREATE INDEX ix_users_permissions_id ON users.permissions (id);

CREATE UNIQUE INDEX ix_users_permissions_name ON users.permissions (name);

CREATE TABLE users.roles (
	id SERIAL NOT NULL, 
	name VARCHAR(100) NOT NULL, 
	description TEXT, 
	created_at TIMESTAMP WITHOUT TIME ZONE, 
	PRIMARY KEY (id)
);

CREATE INDEX ix_users_roles_id ON users.roles (id);

CREATE UNIQUE INDEX ix_users_roles_name ON users.roles (name);

CREATE TABLE users.users (
	id SERIAL NOT NULL, 
	email VARCHAR(255) NOT NULL, 
	username VARCHAR(100), 
	hashed_password VARCHAR(255) NOT NULL, 
	first_name VARCHAR(100), 
	last_name VARCHAR(100), 
	status VARCHAR(20), 
	is_superuser BOOLEAN, 
	is_verified BOOLEAN, 
	created_at TIMESTAMP WITHOUT TIME ZONE, 
	updated_at TIMESTAMP WITHOUT TIME ZONE, 
	last_login TIMESTAMP WITHOUT TIME ZONE, 
	user_metadata TEXT, 
	PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_users_users_email ON users.users (email);

CREATE INDEX ix_users_users_id ON users.users (id);

CREATE UNIQUE INDEX ix_users_users_username ON users.users (username);

CREATE TABLE users.password_reset_tokens (
	id SERIAL NOT NULL, 
	user_id INTEGER NOT NULL, 
	token VARCHAR(255) NOT NULL, 
	expires_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	used BOOLEAN, 
	created_at TIMESTAMP WITHOUT TIME ZONE, 
	PRIMARY KEY (id), 
	FOREIGN KEY(user_id) REFERENCES users.users (id)
);

CREATE INDEX ix_users_password_reset_tokens_id ON users.password_reset_tokens (id);

CREATE UNIQUE INDEX ix_users_password_reset_tokens_token ON users.password_reset_tokens (token);

CREATE TABLE users.role_permissions (
	role_id INTEGER NOT NULL, 
	permission_id INTEGER NOT NULL, 
	PRIMARY KEY (role_id, permission_id), 
	FOREIGN KEY(role_id) REFERENCES users.roles (id), 
	FOREIGN KEY(permission_id) REFERENCES users.permissions (id)
);

CREATE TABLE users.user_roles (
	user_id INTEGER NOT NULL, 
	role_id INTEGER NOT NULL, 
	PRIMARY KEY (user_id, role_id), 
	FOREIGN KEY(user_id) REFERENCES users.users (id), 
	FOREIGN KEY(role_id) REFERENCES users.roles (id)
);
