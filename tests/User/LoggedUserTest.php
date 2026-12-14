<?php declare(strict_types=1);

/**
 * @testCase
 */

namespace Tests\User;

use Flexsyscz\Security\User\LoggedUser;
use Nette\Security\SimpleIdentity;
use Tester\Assert;
use Tester\TestCase;
use Tests\Resources\MemoryUserStorage;
use Tests\Resources\Orm\AppUser;
use Tests\Resources\Orm\AppUsersFacade;
use Tests\Resources\Orm\OrmFactory;

require __DIR__ . '/../bootstrap.php';


final class LoggedUserTest extends TestCase
{
	private AppUsersFacade $facade;
	private LoggedUser $user;


	protected function setUp(): void
	{
		$this->facade = new AppUsersFacade(OrmFactory::create());

		$entity = new AppUser;
		$entity->id = 1;
		$entity->name = 'John';
		$this->facade->getRepository()->persistAndFlush($entity);
		$this->facade->repositoryCalls = 0;

		$this->user = new LoggedUser(new MemoryUserStorage);
		$this->user->injectUsersFacade($this->facade);
	}


	public function testNotLoggedIn(): void
	{
		// regression: getById(null) was called
		Assert::null($this->user->getEntity());
		Assert::same(0, $this->facade->repositoryCalls);
	}


	public function testLoggedOutWithKeptIdentity(): void
	{
		$this->user->login(new SimpleIdentity(1));
		$this->user->logout(clearIdentity: false);
		Assert::null($this->user->getEntity());
		Assert::same(0, $this->facade->repositoryCalls);
	}


	public function testLoggedIn(): void
	{
		$this->user->login(new SimpleIdentity(1));
		$entity = $this->user->getEntity();
		Assert::type(AppUser::class, $entity);
		Assert::same(1, $entity?->getPersistedId());
	}


	public function testMissingUser(): void
	{
		$this->user->login(new SimpleIdentity(99));
		Assert::null($this->user->getEntity());
	}
}


(new LoggedUserTest)->run();
