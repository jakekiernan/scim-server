-- Keyset pagination seeks on the default sort columns plus id.
CREATE INDEX users_user_name_normalized_id_idx ON users (user_name_normalized, id);
CREATE INDEX groups_display_name_normalized_id_idx ON groups (display_name_normalized, id);
