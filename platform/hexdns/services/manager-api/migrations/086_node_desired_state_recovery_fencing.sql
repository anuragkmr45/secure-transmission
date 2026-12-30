ALTER TABLE node_desired_states
	ADD COLUMN IF NOT EXISTS recovery_epochs jsonb NOT NULL DEFAULT '[]'::jsonb,
	ADD COLUMN IF NOT EXISTS fencing_tokens jsonb NOT NULL DEFAULT '[]'::jsonb;

UPDATE node_desired_states
SET recovery_epochs = COALESCE((
	SELECT jsonb_agg(jsonb_build_object(
		'zoneId', fence->>'zoneId',
		'zoneName', fence->>'zoneName',
		'zoneGeneration', (fence->>'zoneGeneration')::bigint,
		'recoveryEpoch', (fence->>'recoveryEpoch')::bigint
	) ORDER BY fence->>'zoneId')
	FROM jsonb_array_elements(zone_delivery_fences) AS fence
), '[]'::jsonb)
WHERE jsonb_typeof(zone_delivery_fences) = 'array'
  AND jsonb_array_length(zone_delivery_fences) > 0
  AND jsonb_array_length(recovery_epochs) = 0;

UPDATE node_desired_states
SET fencing_tokens = COALESCE((
	SELECT jsonb_agg(jsonb_build_object(
		'zoneId', fence->>'zoneId',
		'zoneName', fence->>'zoneName',
		'zoneGeneration', (fence->>'zoneGeneration')::bigint,
		'fencingToken', (fence->>'fencingToken')::bigint
	) ORDER BY fence->>'zoneId')
	FROM jsonb_array_elements(zone_delivery_fences) AS fence
), '[]'::jsonb)
WHERE jsonb_typeof(zone_delivery_fences) = 'array'
  AND jsonb_array_length(zone_delivery_fences) > 0
  AND jsonb_array_length(fencing_tokens) = 0;

DROP TRIGGER IF EXISTS node_desired_state_deliveries_prevent_update ON node_desired_state_deliveries;
DROP TRIGGER IF EXISTS node_desired_state_deliveries_prevent_delete ON node_desired_state_deliveries;

UPDATE node_desired_state_deliveries
SET desired_state = jsonb_set(desired_state, '{recoveryEpochs}', COALESCE((
	SELECT jsonb_agg(jsonb_build_object(
		'zoneId', fence->>'zoneId',
		'zoneName', fence->>'zoneName',
		'zoneGeneration', (fence->>'zoneGeneration')::bigint,
		'recoveryEpoch', (fence->>'recoveryEpoch')::bigint
	) ORDER BY fence->>'zoneId')
	FROM jsonb_array_elements(desired_state->'zoneDeliveryFences') AS fence
), '[]'::jsonb), true)
WHERE jsonb_typeof(desired_state->'zoneDeliveryFences') = 'array'
  AND jsonb_array_length(desired_state->'zoneDeliveryFences') > 0
  AND NOT (desired_state ? 'recoveryEpochs');

UPDATE node_desired_state_deliveries
SET desired_state = jsonb_set(desired_state, '{fencingTokens}', COALESCE((
	SELECT jsonb_agg(jsonb_build_object(
		'zoneId', fence->>'zoneId',
		'zoneName', fence->>'zoneName',
		'zoneGeneration', (fence->>'zoneGeneration')::bigint,
		'fencingToken', (fence->>'fencingToken')::bigint
	) ORDER BY fence->>'zoneId')
	FROM jsonb_array_elements(desired_state->'zoneDeliveryFences') AS fence
), '[]'::jsonb), true)
WHERE jsonb_typeof(desired_state->'zoneDeliveryFences') = 'array'
  AND jsonb_array_length(desired_state->'zoneDeliveryFences') > 0
  AND NOT (desired_state ? 'fencingTokens');

CREATE TRIGGER node_desired_state_deliveries_prevent_update
BEFORE UPDATE ON node_desired_state_deliveries
FOR EACH ROW EXECUTE FUNCTION prevent_node_desired_state_delivery_mutation();

CREATE TRIGGER node_desired_state_deliveries_prevent_delete
BEFORE DELETE ON node_desired_state_deliveries
FOR EACH ROW EXECUTE FUNCTION prevent_node_desired_state_delivery_mutation();
