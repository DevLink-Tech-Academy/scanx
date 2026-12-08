// Plan 12 Task 9: a mongoose schema field holding a secret without select: false.
declare const mongoose: any, Schema: any;
const UserSchema = new Schema({ // expect-finding: js.sensitive-field-serialized covers: Mongoose
  name: String,
  password: String,
});
// Hardened: excluded from query results.
const AccountSchema = new mongoose.Schema({
  name: String,
  password: { type: String, select: false },
});
// Depth parity (phase 3): Sequelize model with a password attribute and no
// defaultScope exclusion.
declare const sequelize: any, DataTypes: any, Model: any;
const Member = sequelize.define("Member", { // expect-finding: js.sensitive-field-serialized covers: Sequelize
  name: DataTypes.STRING,
  password: DataTypes.STRING,
});
class Operator extends Model {}
Operator.init({ // expect-finding: js.sensitive-field-serialized
  name: DataTypes.STRING,
  password: DataTypes.STRING,
}, { sequelize, modelName: "operator" });
// Hardened: the default scope excludes the password.
const Admin = sequelize.define("Admin", {
  name: DataTypes.STRING,
  password: DataTypes.STRING,
}, { defaultScope: { attributes: { exclude: ["password"] } } });
// Depth parity (phase 3): a TypeORM entity whose password column has no select: false
// (reported at the class's @Entity decorator, where the match starts).
@Entity() // expect-finding: js.sensitive-field-serialized covers: TypeORM
class Member {
  @PrimaryGeneratedColumn() id: number;
  @Column() email: string;
  @Column() password: string;
  @Column() createdAt: Date;
}
@Entity("customers") // expect-finding: js.sensitive-field-serialized covers: TypeORM
export class Customer {
  @Column({ unique: true }) email: string;
  @Column({ length: 60 }) password: string;
}
// Hardened: the password column is excluded from default selects.
@Entity()
class Staff {
  @PrimaryGeneratedColumn() id: number;
  @Column({ select: false }) password: string;
  @Column() email: string;
}
// Not an entity: a plain DTO class with a password field.
class LoginForm {
  @IsString() email: string;
  @IsString() password: string;
}
// Hardened: an ordinary field whose name only contains "password".
const Policy = sequelize.define("Policy", {
  passwordPolicy: DataTypes.STRING,
  tokenCount: DataTypes.INTEGER,
});
// Fix pass: Model.init always passes the Sequelize instance; define is the
// Sequelize instance's method.
declare const db: any;
class Vault extends Model {}
Vault.init({ secret: DataTypes.STRING }, { sequelize: db, tableName: "vaults" }); // expect-finding: js.sensitive-field-serialized
const Key = db.define("Key", { apiKey: DataTypes.STRING }); // expect-finding: js.sensitive-field-serialized
// Not Sequelize: an SDK's init options and a registry's define.
declare const sdk: any, Analytics: any, registry: any, cfg: any;
sdk.init({ apiKey: process.env.KEY, region: "eu" }, { debug: false });
Analytics.init({ secret: cfg.s }, {});
const store = registry.define("auth", { secret: null, pin: "" });
