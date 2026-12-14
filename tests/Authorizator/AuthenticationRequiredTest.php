<?php declare(strict_types=1);

/**
 * @testCase
 */

namespace Tests\Authorizator;

use Nette\Security\SimpleIdentity;
use Nette\Security\User;
use ReflectionClass;
use Tester\Assert;
use Tester\TestCase;
use Tests\Resources\AuthPresenter;
use Tests\Resources\MemoryUserStorage;

require __DIR__ . '/../bootstrap.php';


final class AuthenticationRequiredTest extends TestCase
{
	public function testLoggedIn(): void
	{
		$user = new User(new MemoryUserStorage);
		$presenter = (new AuthPresenter)->withUser($user);
		Assert::false($presenter->checkPermissions(new ReflectionClass($presenter)));

		$user->login(new SimpleIdentity(1));
		Assert::true($presenter->checkPermissions(new ReflectionClass($presenter)));

		$user->logout();
		Assert::false($presenter->checkPermissions(new ReflectionClass($presenter)));
	}
}


(new AuthenticationRequiredTest)->run();
