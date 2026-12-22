-- CyberNexus v3.0.0 migration
-- Compatible with SQLite, PGlite, and Supabase PostgreSQL (via store.js dialect translator).
-- Preserves all v2.0 tables and adds multi-tenant org isolation, RBAC, MFA,
-- specialized scan tables, incidents v3, notifications, threat intelligence,
-- asset inventory, watchlists, AI conversations, API usage, and reporting.

CREATE TABLE IF NOT EXISTS `organizations` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`slug` text NOT NULL UNIQUE,
	`plan` text NOT NULL DEFAULT 'standard',
	`settings_json` text,
	`created` integer NOT NULL,
	`updated` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `roles` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`description` text,
	`level` integer NOT NULL,
	`is_system` integer NOT NULL DEFAULT 1
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `permissions` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`description` text,
	`category` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `role_permissions` (
	`role_id` text NOT NULL,
	`permission_id` text NOT NULL,
	PRIMARY KEY (`role_id`, `permission_id`)
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `profiles` (
	`member_id` text PRIMARY KEY NOT NULL,
	`display_name` text,
	`title` text,
	`phone` text,
	`timezone` text,
	`avatar_url` text,
	`bio` text,
	`notification_prefs` text,
	`updated` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `organization_memberships` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`member_id` text NOT NULL,
	`role` text NOT NULL,
	`status` text NOT NULL DEFAULT 'active',
	`invited_by` text,
	`joined_at` integer NOT NULL,
	UNIQUE (`org_id`, `member_id`)
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `org_member_org_idx` ON `organization_memberships` (`org_id`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `invitations` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`email` text NOT NULL,
	`role` text NOT NULL,
	`token_digest` text NOT NULL UNIQUE,
	`invited_by` text NOT NULL,
	`expires` integer NOT NULL,
	`accepted_at` integer,
	`revoked_at` integer,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `invitations_org_idx` ON `invitations` (`org_id`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `login_history` (
	`id` text PRIMARY KEY NOT NULL,
	`member_id` text,
	`org_id` text,
	`email` text NOT NULL,
	`event` text NOT NULL,
	`success` integer NOT NULL,
	`ip_hash` text,
	`user_agent` text,
	`detail` text,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `login_history_member_idx` ON `login_history` (`member_id`);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `login_history_time_idx` ON `login_history` (`created`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `password_resets` (
	`id` text PRIMARY KEY NOT NULL,
	`member_id` text NOT NULL,
	`token_digest` text NOT NULL UNIQUE,
	`expires` integer NOT NULL,
	`used_at` integer,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `email_verifications` (
	`id` text PRIMARY KEY NOT NULL,
	`member_id` text NOT NULL,
	`email` text NOT NULL,
	`token_digest` text NOT NULL UNIQUE,
	`expires` integer NOT NULL,
	`used_at` integer,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `mfa_recovery_codes` (
	`id` text PRIMARY KEY NOT NULL,
	`member_id` text NOT NULL,
	`code_digest` text NOT NULL,
	`used_at` integer,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `mfa_recovery_member_idx` ON `mfa_recovery_codes` (`member_id`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `url_scans` (
	`scan_id` text PRIMARY KEY NOT NULL,
	`org_id` text,
	`host` text NOT NULL,
	`protocol` text,
	`url_length` integer,
	`ml_flagged` integer,
	`ml_score` double precision,
	`model_version` text,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `email_scans` (
	`scan_id` text PRIMARY KEY NOT NULL,
	`org_id` text,
	`sender_domain` text,
	`reply_to_domain` text,
	`return_path_domain` text,
	`spf_status` text,
	`dkim_status` text,
	`dmarc_status` text,
	`links_count` integer,
	`attachments_count` integer,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `file_scans` (
	`scan_id` text PRIMARY KEY NOT NULL,
	`org_id` text,
	`file_name` text NOT NULL,
	`sha256` text NOT NULL,
	`mime_type` text,
	`signature` text,
	`size_bytes` integer,
	`entropy` double precision,
	`clamav_status` text,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `log_analysis` (
	`scan_id` text PRIMARY KEY NOT NULL,
	`org_id` text,
	`source_name` text,
	`format` text,
	`lines_count` integer,
	`failures_count` integer,
	`peak_per_ip` integer,
	`privilege_events` integer,
	`denied_events` integer,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `extension_analysis` (
	`scan_id` text PRIMARY KEY NOT NULL,
	`org_id` text,
	`extension_name` text NOT NULL,
	`manifest_version` integer,
	`version` text,
	`permissions_count` integer,
	`broad_access` integer,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `evidence_chain` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text,
	`scan_id` text,
	`sha256` text NOT NULL,
	`file_name` text,
	`mime_type` text,
	`size_bytes` integer,
	`action` text NOT NULL,
	`actor` text NOT NULL,
	`notes` text,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `evidence_sha_idx` ON `evidence_chain` (`sha256`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `incident_comments` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text,
	`incident_id` text NOT NULL,
	`author_id` text,
	`author_email` text NOT NULL,
	`body` text NOT NULL,
	`is_internal` integer NOT NULL DEFAULT 0,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `comments_incident_idx` ON `incident_comments` (`incident_id`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `notifications` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text,
	`member_id` text,
	`severity` text NOT NULL,
	`category` text NOT NULL,
	`title` text NOT NULL,
	`body` text NOT NULL,
	`link_type` text,
	`link_id` text,
	`read_at` integer,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `notif_org_time` ON `notifications` (`org_id`, `created`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `security_alerts` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text,
	`scan_id` text,
	`incident_id` text,
	`severity` text NOT NULL,
	`status` text NOT NULL DEFAULT 'open',
	`rule_name` text NOT NULL,
	`summary` text NOT NULL,
	`acknowledged_by` text,
	`acknowledged_at` integer,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `alert_org_status` ON `security_alerts` (`org_id`, `status`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `reports` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text,
	`report_id` text NOT NULL UNIQUE,
	`title` text NOT NULL,
	`report_type` text NOT NULL,
	`format` text NOT NULL,
	`filters_json` text,
	`record_count` integer NOT NULL,
	`created_by` text NOT NULL,
	`confidentiality` text NOT NULL DEFAULT 'Internal',
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `reports_org_time` ON `reports` (`org_id`, `created`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `api_usage` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text,
	`member_id` text,
	`provider` text NOT NULL,
	`endpoint` text NOT NULL,
	`tokens_in` integer DEFAULT 0,
	`tokens_out` integer DEFAULT 0,
	`cost_usd_micros` integer DEFAULT 0,
	`status_code` integer,
	`latency_ms` integer,
	`cached` integer DEFAULT 0,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `api_usage_time` ON `api_usage` (`org_id`, `created`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `system_settings` (
	`org_id` text NOT NULL,
	`key` text NOT NULL,
	`value_json` text NOT NULL,
	`updated_by` text,
	`updated` integer NOT NULL,
	PRIMARY KEY (`org_id`, `key`)
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `threat_intelligence` (
	`id` text PRIMARY KEY NOT NULL,
	`source` text NOT NULL,
	`external_id` text NOT NULL UNIQUE,
	`title` text NOT NULL,
	`vendor` text,
	`product` text,
	`severity` text,
	`cvss_score` double precision,
	`description` text,
	`action` text,
	`published_at` text,
	`due_date` text,
	`url` text,
	`raw_json` text,
	`synced_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `ti_source_idx` ON `threat_intelligence` (`source`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `asset_inventory` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`name` text NOT NULL,
	`vendor` text NOT NULL,
	`product` text NOT NULL,
	`version` text,
	`category` text,
	`criticality` text NOT NULL DEFAULT 'Medium',
	`owner` text,
	`notes` text,
	`created` integer NOT NULL,
	`updated` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `assets_org_idx` ON `asset_inventory` (`org_id`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `watchlists` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`member_id` text NOT NULL,
	`cve_id` text NOT NULL,
	`notes` text,
	`status` text NOT NULL DEFAULT 'watching',
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `watchlist_org_idx` ON `watchlists` (`org_id`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `reputation_cache` (
	`cache_key` text PRIMARY KEY NOT NULL,
	`provider` text NOT NULL,
	`indicator_type` text NOT NULL,
	`result_json` text NOT NULL,
	`expires` integer NOT NULL,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `ai_conversations` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`member_id` text NOT NULL,
	`title` text NOT NULL,
	`scan_id` text,
	`model` text,
	`created` integer NOT NULL,
	`updated` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `ai_conv_member_idx` ON `ai_conversations` (`member_id`, `updated`);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `ai_messages` (
	`id` text PRIMARY KEY NOT NULL,
	`conversation_id` text NOT NULL,
	`role` text NOT NULL,
	`content` text NOT NULL,
	`provider` text,
	`model` text,
	`tokens_in` integer DEFAULT 0,
	`tokens_out` integer DEFAULT 0,
	`created` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `ai_msg_conv_idx` ON `ai_messages` (`conversation_id`, `created`);
--> statement-breakpoint
ALTER TABLE `members` ADD COLUMN `org_id` text;
--> statement-breakpoint
ALTER TABLE `members` ADD COLUMN `display_name` text;
--> statement-breakpoint
ALTER TABLE `members` ADD COLUMN `email_verified` integer DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `members` ADD COLUMN `mfa_enabled` integer DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `members` ADD COLUMN `mfa_secret` text;
--> statement-breakpoint
ALTER TABLE `members` ADD COLUMN `failed_attempts` integer DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `members` ADD COLUMN `locked_until` integer;
--> statement-breakpoint
ALTER TABLE `members` ADD COLUMN `deactivated_at` integer;
--> statement-breakpoint
ALTER TABLE `members` ADD COLUMN `last_login` integer;
--> statement-breakpoint
ALTER TABLE `members` ADD COLUMN `updated` integer;
--> statement-breakpoint
ALTER TABLE `sessions` ADD COLUMN `org_id` text;
--> statement-breakpoint
ALTER TABLE `sessions` ADD COLUMN `user_agent` text;
--> statement-breakpoint
ALTER TABLE `sessions` ADD COLUMN `ip_hash` text;
--> statement-breakpoint
ALTER TABLE `sessions` ADD COLUMN `device_label` text;
--> statement-breakpoint
ALTER TABLE `sessions` ADD COLUMN `remember_me` integer DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `sessions` ADD COLUMN `last_seen` integer;
--> statement-breakpoint
ALTER TABLE `sessions` ADD COLUMN `created` integer;
--> statement-breakpoint
ALTER TABLE `scans` ADD COLUMN `org_id` text;
--> statement-breakpoint
ALTER TABLE `scans` ADD COLUMN `type` text;
--> statement-breakpoint
ALTER TABLE `scans` ADD COLUMN `target` text;
--> statement-breakpoint
ALTER TABLE `scans` ADD COLUMN `severity` text;
--> statement-breakpoint
ALTER TABLE `scans` ADD COLUMN `region` text;
--> statement-breakpoint
ALTER TABLE `scans` ADD COLUMN `sha256` text;
--> statement-breakpoint
ALTER TABLE `scans` ADD COLUMN `is_example` integer DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `scans` ADD COLUMN `source_id` text;
--> statement-breakpoint
ALTER TABLE `incidents` ADD COLUMN `org_id` text;
--> statement-breakpoint
ALTER TABLE `incidents` ADD COLUMN `priority` text DEFAULT 'Normal';
--> statement-breakpoint
ALTER TABLE `incidents` ADD COLUMN `description` text;
--> statement-breakpoint
ALTER TABLE `incidents` ADD COLUMN `acknowledged_at` integer;
--> statement-breakpoint
ALTER TABLE `incidents` ADD COLUMN `responded_at` integer;
--> statement-breakpoint
ALTER TABLE `incidents` ADD COLUMN `resolved_at` integer;
--> statement-breakpoint
ALTER TABLE `incidents` ADD COLUMN `escalated` integer DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `incidents` ADD COLUMN `reopen_count` integer DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `incidents` ADD COLUMN `resolution_note` text;
--> statement-breakpoint
ALTER TABLE `audit` ADD COLUMN `org_id` text;
--> statement-breakpoint
ALTER TABLE `audit` ADD COLUMN `ip_hash` text;
--> statement-breakpoint
ALTER TABLE `audit` ADD COLUMN `metadata_json` text;
--> statement-breakpoint
ALTER TABLE `sources` ADD COLUMN `org_id` text;
--> statement-breakpoint
ALTER TABLE `sources` ADD COLUMN `region` text;
--> statement-breakpoint
ALTER TABLE `sources` ADD COLUMN `source_type` text DEFAULT 'collector';
--> statement-breakpoint
ALTER TABLE `sources` ADD COLUMN `last_error` text;
--> statement-breakpoint
ALTER TABLE `sources` ADD COLUMN `event_count` integer DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `sources` ADD COLUMN `created` integer;
--> statement-breakpoint
ALTER TABLE `sources` ADD COLUMN `rotated_at` integer;
--> statement-breakpoint
ALTER TABLE `delivery` ADD COLUMN `org_id` text;
--> statement-breakpoint
ALTER TABLE `delivery` ADD COLUMN `channel` text DEFAULT 'smtp';
--> statement-breakpoint
ALTER TABLE `delivery` ADD COLUMN `recipient` text;
--> statement-breakpoint
ALTER TABLE `delivery` ADD COLUMN `subject` text;
--> statement-breakpoint
ALTER TABLE `delivery` ADD COLUMN `event_type` text DEFAULT 'incident_high';
--> statement-breakpoint
ALTER TABLE `delivery` ADD COLUMN `last_error` text;
--> statement-breakpoint
ALTER TABLE `delivery` ADD COLUMN `created` integer;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `scan_org_time` ON `scans` (`org_id`, `created`);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `case_org_status` ON `incidents` (`org_id`, `status`);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `audit_org_time` ON `audit` (`org_id`, `created`);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `members_org_idx` ON `members` (`org_id`);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `sessions_member_idx` ON `sessions` (`member`);
