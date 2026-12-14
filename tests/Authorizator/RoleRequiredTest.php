<?php declare(strict_types=1);

/**
 * @testCase
 */

namespace Tests\Authorizator;

use Nette\Security\SimpleIdentity;
use Nette\Security\User;
use ReflectionClass;
use ReflectionMethod;
use Tester\Assert;
use Tester\TestCase;
use Tests\Resources\MemoryUserStorage;
use Tests\Resources\RolePresenter;

require __DIR__ . '/../bootstrap.php';


final class RoleRequiredTest extends TestCase
{
	/**
	 * @param  list<string>|null  $roles  null = not logged in
	 */
	private static function check(?array $roles, ?string $method = null): bool
	{
		$user = new User(new MemoryUserStorage);
		if ($roles !== null) {
			$user->login(new SimpleIdentity(1, $roles));
		}

		return (new RolePresenter)->withUser($user)->checkPermissions($method === null
			? new ReflectionClass(RolePresenter::class)
			: new ReflectionMethod(RolePresenter::class, $method));
	}


	public function testClassRoles(): void
	{
		Assert::true(self::check(['admin'])); // enum
		Assert::true(self::check(['editor'])); // string, previously failed on $argument->value
		Assert::false(self::check(['reader']));
		Assert::false(self::check(null));
		Assert::false(self::check([]));
	}


	public function testMethodRoles(): void
	{
		Assert::true(self::check(['admin'], 'actionAdmin'));
		Assert::false(self::check(['editor'], 'actionAdmin'));
		Assert::true(self::check(['reader'], 'actionRead'));
		Assert::true(self::check(['editor'], 'actionRead'));
		Assert::false(self::check(['admin'], 'actionRead'));
		Assert::false(self::check(null, 'actionAdmin'));
	}


	public function testMethodWithoutRolesInheritsClassRoles(): void
	{
		Assert::true(self::check(['editor'], 'actionDefault'));
		Assert::false(self::check(['reader'], 'actionDefault'));
	}


	public function testUnsupportedElement(): void
	{
		$user = new User(new MemoryUserStorage);
		$user->login(new SimpleIdentity(1, ['admin']));
		Assert::false((new RolePresenter)->withUser($user)->checkPermissions('RolePresenter'));
	}
}


(new RoleRequiredTest)->run();
