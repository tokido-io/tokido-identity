-- Tokido Identity 0.10.0. Tested on PostgreSQL and H2.
-- List columns hold {"v":["a","b"]}, claims a JSON object.

create table if not exists tokido_client (
    client_id       varchar      not null primary key,
    secret_hash     varchar,
    client_name     varchar      not null,
    redirect_uris   varchar      not null,
    grant_types     varchar      not null,
    scopes          varchar      not null,
    auth_methods    varchar      not null,
    require_pkce    boolean      not null,
    require_consent boolean      not null
);

create table if not exists tokido_user (
    subject         varchar(255) not null primary key,
    username        varchar      not null unique,
    password_hash   varchar,
    enabled         boolean      not null,
    logins_valid_from timestamp(6) with time zone,
    claims          varchar      not null
);

create table if not exists tokido_code (
    code_hash       varchar      not null primary key,
    grant_id        varchar      not null,
    client_id       varchar      not null,
    redirect_uri    varchar      not null,
    scopes          varchar      not null,
    nonce           varchar,
    code_challenge  varchar,
    subject         varchar(255) not null,
    auth_time       timestamp(6) with time zone not null,
    acr             varchar,
    amr             varchar      not null,
    issued_at       timestamp(6) with time zone not null,
    expires_at      timestamp(6) with time zone not null,
    redeemed        boolean      default false not null
);
create index if not exists tokido_code_expires_at on tokido_code (expires_at);

create table if not exists tokido_refresh_token (
    token_hash      varchar      not null primary key,
    grant_id        varchar      not null,
    client_id       varchar      not null,
    scopes          varchar      not null,
    subject         varchar(255) not null,
    auth_time       timestamp(6) with time zone not null,
    acr             varchar,
    amr             varchar      not null,
    granted_at      timestamp(6) with time zone not null,
    expires_at      timestamp(6) with time zone not null,
    redeemed        boolean      default false not null
);
create index if not exists tokido_refresh_token_expires_at on tokido_refresh_token (expires_at);
create index if not exists tokido_refresh_token_grant_id on tokido_refresh_token (grant_id);

create table if not exists tokido_revoked_grant (
    grant_id        varchar      not null primary key,
    revoked_at      timestamp(6) with time zone not null
);

create table if not exists tokido_revoked_access_token (
    jti             varchar      not null primary key,
    expires_at      timestamp(6) with time zone not null
);

create table if not exists tokido_consent (
    subject         varchar(255) not null,
    client_id       varchar      not null,
    scopes          varchar      not null,
    granted_at      timestamp(6) with time zone not null,
    primary key (subject, client_id)
);

-- key_use is 'sig' or 'enc'; material is encrypted with the master key.
create table if not exists tokido_key (
    kid             varchar      not null primary key,
    key_use         varchar(3)   not null,
    generation      integer      not null,
    material        varchar      not null,
    created_at      timestamp(6) with time zone not null,
    unique (key_use, generation)
);

create index if not exists tokido_code_subject on tokido_code (subject);
create index if not exists tokido_refresh_token_subject on tokido_refresh_token (subject);

-- Added in 0.10.0; null means none.
alter table tokido_client add column if not exists post_logout_redirect_uris varchar;
alter table tokido_code add column if not exists requested_claims varchar;
alter table tokido_refresh_token add column if not exists requested_claims varchar;
