<?php declare(strict_types=1);

namespace Flexsyscz\Security\Authorizator\Traits;

use Flexsyscz\Security\Authorizator\Attributes\AllowedRole;
use Nette\Application\UI\Presenter;
use ReflectionAttribute;
use ReflectionClass;
use ReflectionFunctionAbstract;


/**
 * Authorization of a presenter by roles. The element (presenter class or its method) is allowed when the user
 * is logged in and is in one of the roles given by #[AllowedRole] on it. A method without #[AllowedRole] uses the roles
 * of the presenter class.
 *
 * @phpstan-require-extends Presenter
 */
trait RoleRequired
{
	public function checkPermissions(mixed $element): bool
	{
		$user = $this->getUser();
		if (!$user->isLoggedIn() || !($element instanceof ReflectionClass || $element instanceof ReflectionFunctionAbstract)) {
			return false;
		}

		$roles = self::roleRequiredGetRoles($element);
		if ($roles === [] && $element instanceof ReflectionFunctionAbstract) {
			$roles = self::roleRequiredGetRoles(new ReflectionClass($this));
		}

		foreach ($roles as $role) {
			if ($user->isInRole($role)) {
				return true;
			}
		}

		return false;
	}


	/**
	 * @param  ReflectionClass<*>|ReflectionFunctionAbstract  $element
	 * @return list<string>
	 */
	private static function roleRequiredGetRoles(ReflectionClass|ReflectionFunctionAbstract $element): array
	{
		$roles = [];
		foreach ($element->getAttributes(AllowedRole::class, ReflectionAttribute::IS_INSTANCEOF) as $attribute) {
			$roles = [...$roles, ...$attribute->newInstance()->roles];
		}

		return $roles;
	}
}
