# Negative test: same namespace, same service account, therefore the SAME IAM
# role via Pod Identity -- but an isolated (not confidential) sandbox, so it
# has no attestation to offer. KMS must refuse.
apiVersion: v1
kind: Pod
metadata:
  name: same-role-no-attestation
  namespace: confidential
  labels: { test: no-attestation }
spec:
  runtimeClassName: isolated-sandbox
  serviceAccountName: vault
  automountServiceAccountToken: false
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: aws
      image: public.ecr.aws/aws-cli/aws-cli:latest
      command: ["sh", "-c"]
      args:
        - |
          aws sts get-caller-identity --query Arn --output text
          aws s3 cp "s3://${SEALED_BUCKET}/vault/signing-key.sealed" /tmp/sealed --only-show-errors
          if aws kms decrypt --key-id "${KMS_KEY_ARN}" --ciphertext-blob fileb:///tmp/sealed \
               --encryption-context purpose=vault-signing-key --query KeyId --output text 2>/tmp/err; then
            echo "RESULT: DECRYPTED  <-- the key policy is NOT enforcing attestation"; exit 1
          else
            cat /tmp/err; echo "RESULT: denied without attestation (expected)"
          fi
      env:
        - { name: AWS_REGION, value: "${AWS_REGION}" }
        - { name: HOME, value: /tmp }
      resources:
        requests: { cpu: 250m, memory: 256Mi, ephemeral-storage: 64Mi }
        limits: { cpu: "1", memory: 256Mi, ephemeral-storage: 64Mi }
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: ["ALL"] }
      volumeMounts:
        - { name: tmp, mountPath: /tmp }
  volumes:
    - name: tmp
      emptyDir: {}
