Changelog
=========

2.2 (2026-12-14)
----------------

**Upgrade notes**

- PHP is limited to 8.1 - 8.4. Requires `flexsyscz/model` 2.1 and requires directly `flexsyscz/file-system` and `nette/application`, which were installed as dependencies of `flexsyscz/application` before. `tracy/tracy` is not required anymore.
- `AccessControlList`: a method checks its own `#[RequiredPermission]`, a successful check of the presenter class does not allow it anymore. A method without `#[RequiredPermission]` uses the privileges of the presenter class.
- `AccessControlList`: signals of nested components (`grid-filter-submit`) are checked by the factory of the top-level component (`createComponentGrid`). Signals are checked by the injected ACL instead of the authorizator of `User`.
- `AccessControlList`: an error of the ACL (unknown role or resource) denies access.
- `RoleRequired`: a method without `#[AllowedRole]` uses the roles of the presenter class, it was denied before.
- `#[RequiredPermission]` and `#[AllowedRole]` can be used only on classes and methods.
- `EntityAuthorizator` does not scan the application directory. It authorizes every entity with the method `onAuthorize()`, also from outside the application directory. A result other than `true` denies access.
- `Permission` is not generic anymore (`@template T` removed).

**Added**

- `AuthorizableEntity` interface for entities authorized by `EntityAuthorizator`.
- `#[RequiredPermission]` and `#[AllowedRole]` accept strings and backed enums (e.g. `Privilege::View`), are repeatable and expose the values in properties `$privileges` and `$roles`.
- Tests, documentation, license and continuous integration.

**Fixed**

- `AccessControlList`: a successful check of the presenter class allowed every following method, even when the user did not have its privilege.
- `AccessControlList`: signals of nested components were not checked.
- `RoleRequired` failed with a string role and `#[RequiredPermission]` failed with an enum privilege.
- `EntityAuthorizator` rebuilt the class index of the application on every request.
- `Permission::loadResources()` failed when a resource was already added, interfaces extending `Resource` are skipped.
- `LoggedUser::getEntity()` queried the repository when the user was not logged in.


Older versions
--------------

See [commits](https://github.com/flexsyscz/security/commits/v2.1.1).
