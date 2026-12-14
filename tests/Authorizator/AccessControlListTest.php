<?php declare(strict_types=1);

/**
 * @testCase
 */

namespace Tests\Authorizator;

use Flexsyscz\Security\Authorizator\Permission;
use Nette\Security\SimpleIdentity;
use Nette\Security\User;
use ReflectionClass;
use ReflectionMethod;
use Tester\Assert;
use Tester\TestCase;
use Tests\Resources\AclPresenter;
use Tests\Resources\MemoryUserStorage;

require __DIR__ . '/../bootstrap.php';


final class AccessControlListTest extends TestCase
{
	private static function createAcl(): Permission
	{
		$acl = new Permission;
		$acl->addRole('reader');
		$acl->addRole('editor', 'reader');
		$acl->addRole('admin');
		$acl->addResource('article');
		$acl->allow('reader', 'article', 'view');
		$acl->allow('editor', 'article', ['update', 'create']);
		$acl->allow('admin', 'article');
		return $acl;
	}


	/**
	 * @param  list<string>|null  $roles  null = not logged in
	 */
	private static function createPresenter(?array $roles, bool $withUserAuthorizator = true): AclPresenter
	{
		$acl = self::createAcl();
		$user = new User(new MemoryUserStorage, authorizator: $withUserAuthorizator ? $acl : null);
		if ($roles !== null) {
			$user->login(new SimpleIdentity(1, $roles));
		}

		$presenter = (new AclPresenter)->withUser($user);
		$presenter->injectAuthorizator($acl);
		return $presenter;
	}


	private static function check(AclPresenter $presenter, ?string $method = null): bool
	{
		return $presenter->checkPermissions($method === null
			? new ReflectionClass($presenter)
			: new ReflectionMethod($presenter, $method));
	}


	public function testNotLoggedIn(): void
	{
		$presenter = self::createPresenter(null);
		Assert::false(self::check($presenter));
		Assert::false(self::check($presenter, 'actionDefault'));
	}


	public function testClassPrivilege(): void
	{
		Assert::true(self::check(self::createPresenter(['reader'])));
		Assert::true(self::check(self::createPresenter(['admin'])));
	}


	public function testMethodWithoutPrivilegesInheritsClassPrivileges(): void
	{
		Assert::true(self::check(self::createPresenter(['reader']), 'actionDefault'));
		Assert::true(self::check(self::createPresenter(['reader']), 'handleRefresh'));
	}


	public function testMethodPrivileges(): void
	{
		Assert::false(self::check(self::createPresenter(['reader']), 'actionEdit'));
		Assert::true(self::check(self::createPresenter(['editor']), 'actionEdit'));
		Assert::false(self::check(self::createPresenter(['editor']), 'actionDelete'));
		Assert::true(self::check(self::createPresenter(['admin']), 'actionDelete'));
		Assert::true(self::check(self::createPresenter(['reader', 'admin']), 'actionDelete'));
	}


	public function testAuthorizedClassDoesNotAuthorizeMethod(): void
	{
		// regression: a successful check of the class was returned for every following failed check
		$presenter = self::createPresenter(['reader']);
		Assert::true(self::check($presenter));
		Assert::true($presenter->isAuthorized());

		Assert::false(self::check($presenter, 'actionDelete'));
		Assert::false($presenter->isAuthorized());
	}


	public function testPresenterSignal(): void
	{
		Assert::false(self::check(self::createPresenter(['reader'])->receiveSignal('remove')));
		Assert::true(self::check(self::createPresenter(['admin'])->receiveSignal('remove')));
		Assert::true(self::check(self::createPresenter(['reader'])->receiveSignal('refresh')));
		Assert::true(self::check(self::createPresenter(['reader'])->receiveSignal('unknown')));
	}


	public function testComponentSignal(): void
	{
		Assert::false(self::check(self::createPresenter(['reader'])->receiveSignal('grid-sort')));
		Assert::true(self::check(self::createPresenter(['admin'])->receiveSignal('grid-sort')));
		Assert::true(self::check(self::createPresenter(['reader'])->receiveSignal('list-sort')));
	}


	public function testNestedComponentSignal(): void
	{
		// regression: the factory of a nested component (createComponentGrid-filter) was not found and the signal was allowed
		Assert::false(self::check(self::createPresenter(['reader'])->receiveSignal('grid-filter-submit')));
		Assert::true(self::check(self::createPresenter(['admin'])->receiveSignal('grid-filter-submit')));
		Assert::true(self::check(self::createPresenter(['reader'])->receiveSignal('list-filter-submit')));
	}


	public function testSignalIsCheckedByInjectedAcl(): void
	{
		// regression: signals were checked by the authorizator of User, which may differ (or be missing)
		Assert::true(self::check(self::createPresenter(['admin'], withUserAuthorizator: false)->receiveSignal('remove')));
	}


	public function testAclErrorDeniesAccess(): void
	{
		$presenter = self::createPresenter(['unknown-role']);
		Assert::false(self::check($presenter));
		Assert::count(1, $presenter->flashErrors);

		$presenter->setAuthorized(true);
		Assert::false(self::check($presenter));
		Assert::false($presenter->isAuthorized());
	}


	public function testSetAuthorized(): void
	{
		$presenter = self::createPresenter(['reader']);
		Assert::false($presenter->isAuthorized());
		Assert::same($presenter, $presenter->setAuthorized(true));
		Assert::true($presenter->isAuthorized());
	}
}


(new AccessControlListTest)->run();
