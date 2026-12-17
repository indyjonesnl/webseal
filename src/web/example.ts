const TEMPLATE = `apiVersion: v1
kind: Secret
metadata:
  name: my-secret
  namespace: @NS@
type: Opaque
stringData:
  username: admin
  password: change-me
`;

/** Example Secret using raw (not base64) values via stringData. `namespace` must already be validated. */
export function exampleSecret(namespace = 'default'): string {
  return TEMPLATE.replace('@NS@', () => namespace);
}
