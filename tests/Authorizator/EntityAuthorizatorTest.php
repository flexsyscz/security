<?php declare(strict_types=1);

/**
 * @testCase
 */

namespace Tests\Authorizator;

use Flexsyscz\FileSystem\Directories\AppDirectory;
use Flexsyscz\FileSystem\Directories\DocumentRoot;
use Flexsyscz\FileSystem\Directories\TempDirectory;
use Flexsyscz\Security\Authorizator\EntityAuthorizator;
use Flexsyscz\Security\User\LoggedUser;
use Nette\Security\SimpleIdentity;
use Nette\Utils\FileSystem;
use Nette\Utils\Finder;
use Tester\Assert;
use Tester\TestCase;
use Tests\Resources\MemoryUserStorage;
use Tests\Resources\Orm\LegacyNote;
use Tests\Resources\Orm\Note;
use Tests\Resources\Orm\OrmFactory;
use Tests\Resources\Orm\PlainNote;

require __DIR__ . '/../bootstrap.php';


final class EntityAuthorizatorTest extends TestCase
{
	private EntityAuthorizator $authorizator;


	protected function setUp(): void
	{
		OrmFactory::create(); // initializes the entity metadata

		$user = new LoggedUser(new MemoryUserStorage);
		$user->login(new SimpleIdentity(1));

		$root = new DocumentRoot(TempDir);
		$this->authorizator = new EntityAuthorizator(
			new AppDirectory(TempDir . '/app', $root),
			new TempDirectory(TempDir . '/temp', $root),
			$user,
		);
	}


	public function testConstructorDoesNotScanApplication(): void
	{
		// regression: RobotLoader indexed (and loaded) all classes of the application on every request
		Assert::count(0, Finder::find('*')->from(TempDir . '/temp')->collect());
	}


	public function testAuthorizableEntity(): void
	{
		$note = new Note;
		$note->ownerId = 1;
		Assert::true($this->authorizator->authorize($note));

		$note->ownerId = 2;
		Assert::false($this->authorizator->authorize($note));
	}


	public function testEntityWithMethodOnly(): void
	{
		$note = new LegacyNote;
		$note->result = true;
		Assert::true($this->authorizator->authorize($note));

		foreach ([false, null, 1, 'yes'] as $result) {
			$note->result = $result;
			Assert::false($this->authorizator->authorize($note));
		}
	}


	public function testEntityWithoutMethod(): void
	{
		Assert::true($this->authorizator->authorize(new PlainNote));
	}


	protected function tearDown(): void
	{
		FileSystem::delete(TempDir);
	}
}


(new EntityAuthorizatorTest)->run();
