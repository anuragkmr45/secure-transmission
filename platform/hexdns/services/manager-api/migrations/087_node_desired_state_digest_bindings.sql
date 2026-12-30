ALTER TABLE node_desired_states
	ADD COLUMN IF NOT EXISTS zone_digests jsonb NOT NULL DEFAULT '[]'::jsonb,
	ADD COLUMN IF NOT EXISTS record_set_digests jsonb NOT NULL DEFAULT '[]'::jsonb;

UPDATE node_desired_states
SET zone_digests = COALESCE((
	SELECT jsonb_agg(jsonb_build_object(
		'zoneId', zone->>'zoneId',
		'zoneName', zone->>'zoneName',
		'zoneGeneration', (zone->>'zoneGeneration')::bigint,
		'desiredZoneHash', zone->>'desiredZoneHash'
	) ORDER BY zone_ordinality)
	FROM jsonb_array_elements(zone_record_sets) WITH ORDINALITY AS zone(zone, zone_ordinality)
), '[]'::jsonb)
WHERE jsonb_typeof(zone_record_sets) = 'array'
  AND jsonb_array_length(zone_record_sets) > 0
  AND jsonb_array_length(zone_digests) = 0;

UPDATE node_desired_states
SET record_set_digests = COALESCE((
	SELECT jsonb_agg(jsonb_build_object(
		'zoneId', zone->>'zoneId',
		'zoneName', zone->>'zoneName',
		'zoneGeneration', (zone->>'zoneGeneration')::bigint,
		'name', record_set->>'name',
		'type', record_set->>'type',
		'recordSetHash', record_set->>'recordSetHash',
		'desiredZoneHash', zone->>'desiredZoneHash'
	) ORDER BY zone_ordinality, record_set_ordinality)
	FROM jsonb_array_elements(zone_record_sets) WITH ORDINALITY AS zone(zone, zone_ordinality)
	CROSS JOIN LATERAL jsonb_array_elements(zone->'recordSets') WITH ORDINALITY AS record(record_set, record_set_ordinality)
), '[]'::jsonb)
WHERE jsonb_typeof(zone_record_sets) = 'array'
  AND jsonb_array_length(zone_record_sets) > 0
  AND jsonb_array_length(record_set_digests) = 0;

DROP TRIGGER IF EXISTS node_desired_state_deliveries_prevent_update ON node_desired_state_deliveries;
DROP TRIGGER IF EXISTS node_desired_state_deliveries_prevent_delete ON node_desired_state_deliveries;

UPDATE node_desired_state_deliveries
SET desired_state = jsonb_set(desired_state, '{zoneDigests}', COALESCE((
	SELECT jsonb_agg(jsonb_build_object(
		'zoneId', zone->>'zoneId',
		'zoneName', zone->>'zoneName',
		'zoneGeneration', (zone->>'zoneGeneration')::bigint,
		'desiredZoneHash', zone->>'desiredZoneHash'
	) ORDER BY zone_ordinality)
	FROM jsonb_array_elements(desired_state->'zoneRecordSets') WITH ORDINALITY AS zone(zone, zone_ordinality)
), '[]'::jsonb), true)
WHERE jsonb_typeof(desired_state->'zoneRecordSets') = 'array'
  AND jsonb_array_length(desired_state->'zoneRecordSets') > 0
  AND NOT (desired_state ? 'zoneDigests');

UPDATE node_desired_state_deliveries
SET desired_state = jsonb_set(desired_state, '{recordSetDigests}', COALESCE((
	SELECT jsonb_agg(jsonb_build_object(
		'zoneId', zone->>'zoneId',
		'zoneName', zone->>'zoneName',
		'zoneGeneration', (zone->>'zoneGeneration')::bigint,
		'name', record_set->>'name',
		'type', record_set->>'type',
		'recordSetHash', record_set->>'recordSetHash',
		'desiredZoneHash', zone->>'desiredZoneHash'
	) ORDER BY zone_ordinality, record_set_ordinality)
	FROM jsonb_array_elements(desired_state->'zoneRecordSets') WITH ORDINALITY AS zone(zone, zone_ordinality)
	CROSS JOIN LATERAL jsonb_array_elements(zone->'recordSets') WITH ORDINALITY AS record(record_set, record_set_ordinality)
), '[]'::jsonb), true)
WHERE jsonb_typeof(desired_state->'zoneRecordSets') = 'array'
  AND jsonb_array_length(desired_state->'zoneRecordSets') > 0
  AND NOT (desired_state ? 'recordSetDigests');

CREATE TRIGGER node_desired_state_deliveries_prevent_update
BEFORE UPDATE ON node_desired_state_deliveries
FOR EACH ROW EXECUTE FUNCTION prevent_node_desired_state_delivery_mutation();

CREATE TRIGGER node_desired_state_deliveries_prevent_delete
BEFORE DELETE ON node_desired_state_deliveries
FOR EACH ROW EXECUTE FUNCTION prevent_node_desired_state_delivery_mutation();
