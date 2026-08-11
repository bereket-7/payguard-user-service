alter table app_user add column keycloak_user_id varchar(64) unique;
alter table app_user alter column password_hash drop not null;
