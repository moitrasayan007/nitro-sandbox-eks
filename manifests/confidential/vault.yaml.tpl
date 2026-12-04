# Rendered by scripts/render.py. ${VARS} come from the environment.
#
# The Cedar policy is generated from THIS rendered spec (without the policy
# annotation line), so the image digest, args, env, mounts and security
# settings below are all pinned. Change anything -> regenerate the policy ->
# new PCR17 -> redeploy the key policy. `make confidential` does all of that.
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${APP_NAME}
  namespace: confidential
  labels: { app: ${APP_NAME} }
spec:
  replicas: 1
  selector:
    matchLabels: { app: ${APP_NAME} }
  template:
    metadata:
      labels: { app: ${APP_NAME} }
      annotations:  #@policy
        sandbox.amazonaws.com/policy: "${CEDAR_POLICY}"  #@policy
    spec:
      runtimeClassName: confidential-sandbox
      serviceAccountName: vault
      automountServiceAccountToken: false
      enableServiceLinks: false
      hostPID: false
      hostIPC: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        supplementalGroupsPolicy: Strict
        seccompProfile: { type: RuntimeDefault }
      containers:
        - name: vault
          image: ${IMAGE}
          imagePullPolicy: IfNotPresent
          env:
            - { name: AWS_REGION, value: "${AWS_REGION}" }
            - { name: AWS_DEFAULT_REGION, value: "${AWS_REGION}" }
            - { name: SEALED_BUCKET, value: "${SEALED_BUCKET}" }
            - { name: SEALED_OBJECT_KEY, value: "vault/signing-key.sealed" }
            - { name: KMS_KEY_ARN, value: "${KMS_KEY_ARN}" }
          ports:
            - { name: http, containerPort: 8080 }
          readinessProbe:
            httpGet: { path: /healthz, port: http }
            periodSeconds: 5
            failureThreshold: 3
          livenessProbe:
            httpGet: { path: /livez, port: http }
            periodSeconds: 20
          resources:
            requests: { cpu: "1", memory: 512Mi, ephemeral-storage: 128Mi }
            limits: { cpu: "1", memory: 512Mi, ephemeral-storage: 128Mi }
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: ["ALL"] }
