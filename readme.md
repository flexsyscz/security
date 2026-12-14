Flexsys Security
================

Authorization of Nette presenters by the ACL, roles or authentication, authorization of Nextras ORM entities and the logged user with access to its entity.

Requirements
------------

- PHP 8.1 – 8.4
- Nette Application 3.2, Nette Security 3.2, Nextras ORM 5

```sh
composer require flexsyscz/security
```

Presenters
----------

The traits define the method `checkPermissions(mixed $element): bool`. Call it from `checkRequirements()` of your base presenter:

```php
public function checkRequirements(mixed $element): void
{
	if (method_exists($this, 'checkPermissions') && !$this->checkPermissions($element)) {
		$this->redirect(':Front:Sign:in');
	}

	parent::checkRequirements($element);
}
```

Nette checks the presenter class first and then every called `action*`, `render*` and `handle*` method. A method without its own attribute uses the attribute of the presenter class.

### AuthenticationRequired

Any logged-in user is allowed.

### RoleRequired

The user must be in one of the roles given by `#[AllowedRole]`. Roles are strings or backed enums.

```php
#[AllowedRole(Role::Admin, 'editor')]
final class ArticlePresenter extends BasePresenter
{
	use RoleRequired;

	#[AllowedRole(Role::Admin)]
	public function actionDelete(int $id): void
	{
	}
}
```

### AccessControlList

The presenter is the ACL resource (`getResourceId()`), the user must have one of the privileges given by `#[RequiredPermission]`, or all privileges on the resource when there is no attribute. Privileges are strings or backed enums, e.g. `Privilege`.

```php
#[RequiredPermission(Privilege::View)]
final class ArticlePresenter extends BasePresenter implements Nette\Security\Resource
{
	use AccessControlList;

	#[RequiredPermission(Privilege::Delete)]
	public function handleDelete(int $id): void
	{
	}

	#[RequiredPermission(Privilege::Update)]
	protected function createComponentEditForm(): Form
	{
	}
}
```

The ACL (`Flexsyscz\Security\Authorizator\Permission`) is injected by `injectAuthorizator()`. A received signal is checked first: the signal handler of the presenter, or the factory of the top-level component which receives it. A signal without `#[RequiredPermission]` is allowed. `isAuthorized()` returns the result of the last check.

`Permission::loadResources($appDir, $tempDir)` adds all instantiable classes from the directory implementing `Nette\Security\Resource` as resources.

Entities
--------

`EntityAuthorizator::authorize($entity)` asks the entity by its method `onAuthorize(LoggedUser $user): bool`, see the interface `AuthorizableEntity`. An entity without the method is allowed.

```php
final class Article extends Entity implements AuthorizableEntity
{
	public function onAuthorize(LoggedUser $user): bool
	{
		return $this->author->id === $user->getId();
	}
}
```

Logged user
-----------

`LoggedUser` extends `Nette\Security\User`, `getEntity()` returns the entity of the logged user from `UsersFacade` (`flexsyscz/model`), or `null`.
