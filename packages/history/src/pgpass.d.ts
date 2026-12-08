/** pgpass ships no types: the callback gets the matching password, or undefined. */
declare module "pgpass" {
  function pgpass(connInfo: object, cb: (password: string | undefined) => void): void;
  export default pgpass;
}
